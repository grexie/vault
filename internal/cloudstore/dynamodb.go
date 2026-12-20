package cloudstore

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

const dynamoScopeIndex = "scope-index"

// DynamoAPI is the minimal AWS DynamoDB client surface needed by DynamoDB,
// allowing isolated unit tests without network access.
type DynamoAPI interface {
	DescribeTable(ctx context.Context, params *dynamodb.DescribeTableInput, optFns ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error)
	GetItem(ctx context.Context, params *dynamodb.GetItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	Query(ctx context.Context, params *dynamodb.QueryInput, optFns ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	PutItem(ctx context.Context, params *dynamodb.PutItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	DeleteItem(ctx context.Context, params *dynamodb.DeleteItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error)
}

// DynamoDB implements Backend over an AWS DynamoDB table with PK "id" (S),
// GSI "scope-index" (HASH "scope" S, RANGE "id" S), and TTL attribute "ttl" (N).
type DynamoDB struct {
	client DynamoAPI
	table  string
}

// NewDynamoDB wraps an initialized DynamoAPI client.
func NewDynamoDB(client DynamoAPI, table string) (*DynamoDB, error) {
	table = strings.TrimSpace(table)
	if client == nil || table == "" {
		return nil, errors.New("DynamoDB client and table name are required")
	}
	return &DynamoDB{client: client, table: table}, nil
}

// ConnectDynamoDB loads AWS credentials/region from standard SDK config (ECS task role,
// EC2 IMDS, or environment), verifies table reachability via DescribeTable, and returns
// an encrypted Store backed by DynamoDB.
func ConnectDynamoDB(ctx context.Context, table, region, endpoint string, key []byte) (*Store, error) {
	table = strings.TrimSpace(table)
	if table == "" {
		return nil, errors.New("DynamoDB table name is required")
	}
	var loadOpts []func(*awsconfig.LoadOptions) error
	if r := strings.TrimSpace(region); r != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(r))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	var clientOpts []func(*dynamodb.Options)
	if ep := strings.TrimSpace(endpoint); ep != "" {
		clientOpts = append(clientOpts, func(o *dynamodb.Options) {
			o.BaseEndpoint = aws.String(ep)
		})
	}
	client := dynamodb.NewFromConfig(cfg, clientOpts...)
	if _, err := client.DescribeTable(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(table),
	}); err != nil {
		return nil, fmt.Errorf("describe dynamodb table %q: %w", table, err)
	}
	backend, err := NewDynamoDB(client, table)
	if err != nil {
		return nil, err
	}
	return New(backend, key)
}

func (d *DynamoDB) Get(ctx context.Context, id string) (Document, error) {
	out, err := d.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(d.table),
		ConsistentRead: aws.Bool(true),
		Key: map[string]types.AttributeValue{
			"id": &types.AttributeValueMemberS{Value: id},
		},
	})
	if err != nil {
		return Document{}, err
	}
	if len(out.Item) == 0 {
		return Document{}, ErrNotFound
	}
	return unmarshalDynamoDocument(out.Item)
}

func (d *DynamoDB) List(ctx context.Context, scope string) ([]Document, error) {
	out := make([]Document, 0, 32)
	var startKey map[string]types.AttributeValue
	for {
		res, err := d.client.Query(ctx, &dynamodb.QueryInput{
			TableName:              aws.String(d.table),
			IndexName:              aws.String(dynamoScopeIndex),
			KeyConditionExpression: aws.String("#s = :scope"),
			ExpressionAttributeNames: map[string]string{
				"#s": "scope",
			},
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":scope": &types.AttributeValueMemberS{Value: scope},
			},
			ExclusiveStartKey: startKey,
			Limit:             aws.Int32(2001 - int32(len(out))),
		})
		if err != nil {
			return nil, err
		}
		for _, item := range res.Items {
			doc, err := unmarshalDynamoDocument(item)
			if err != nil {
				return nil, err
			}
			out = append(out, doc)
			if len(out) > 2000 {
				return nil, errors.New("encrypted record scope exceeds supported bound")
			}
		}
		if len(res.LastEvaluatedKey) == 0 {
			break
		}
		startKey = res.LastEvaluatedKey
	}
	return out, nil
}

func (d *DynamoDB) Put(ctx context.Context, doc Document, expected int64) error {
	item := marshalDynamoDocument(doc)
	input := &dynamodb.PutItemInput{
		TableName: aws.String(d.table),
		Item:      item,
	}
	if expected == 0 {
		input.ConditionExpression = aws.String("attribute_not_exists(id)")
	} else {
		input.ConditionExpression = aws.String("version = :expected")
		input.ExpressionAttributeValues = map[string]types.AttributeValue{
			":expected": &types.AttributeValueMemberN{Value: strconv.FormatInt(expected, 10)},
		}
	}
	_, err := d.client.PutItem(ctx, input)
	if err != nil {
		var ccfe *types.ConditionalCheckFailedException
		if errors.As(err, &ccfe) {
			return ErrConflict
		}
		return err
	}
	return nil
}

func (d *DynamoDB) Delete(ctx context.Context, id string) error {
	_, err := d.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: aws.String(d.table),
		Key: map[string]types.AttributeValue{
			"id": &types.AttributeValueMemberS{Value: id},
		},
	})
	return err
}

func (d *DynamoDB) Close(context.Context) error { return nil }

func marshalDynamoDocument(doc Document) map[string]types.AttributeValue {
	item := map[string]types.AttributeValue{
		"id":      &types.AttributeValueMemberS{Value: doc.ID},
		"scope":   &types.AttributeValueMemberS{Value: doc.Scope},
		"version": &types.AttributeValueMemberN{Value: strconv.FormatInt(doc.Version, 10)},
		"payload": &types.AttributeValueMemberB{Value: append([]byte(nil), doc.Payload...)},
	}
	if doc.ExpiresAt != nil {
		ms := doc.ExpiresAt.UnixMilli()
		item["expiresAtMs"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(ms, 10)}
		// Round up to next whole second so DynamoDB TTL never reaps before exact ms expiry.
		ttlSec := (ms + 999) / 1000
		if ttlSec > 0 {
			item["ttl"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(ttlSec, 10)}
		}
	}
	return item
}

func unmarshalDynamoDocument(item map[string]types.AttributeValue) (Document, error) {
	var doc Document
	if v, ok := item["id"].(*types.AttributeValueMemberS); ok {
		doc.ID = v.Value
	} else {
		return Document{}, errors.New("dynamodb item missing string id")
	}
	if v, ok := item["scope"].(*types.AttributeValueMemberS); ok {
		doc.Scope = v.Value
	} else {
		return Document{}, errors.New("dynamodb item missing string scope")
	}
	if v, ok := item["version"].(*types.AttributeValueMemberN); ok {
		n, err := strconv.ParseInt(v.Value, 10, 64)
		if err != nil {
			return Document{}, fmt.Errorf("invalid dynamodb version: %w", err)
		}
		doc.Version = n
	} else {
		return Document{}, errors.New("dynamodb item missing numeric version")
	}
	if v, ok := item["payload"].(*types.AttributeValueMemberB); ok {
		doc.Payload = append([]byte(nil), v.Value...)
	} else {
		return Document{}, errors.New("dynamodb item missing binary payload")
	}
	if v, ok := item["expiresAtMs"].(*types.AttributeValueMemberN); ok {
		ms, err := strconv.ParseInt(v.Value, 10, 64)
		if err != nil {
			return Document{}, fmt.Errorf("invalid dynamodb expiresAtMs: %w", err)
		}
		t := time.UnixMilli(ms).UTC()
		doc.ExpiresAt = &t
	}
	return doc, nil
}
