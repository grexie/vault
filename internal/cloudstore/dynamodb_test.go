package cloudstore

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

type fakeDynamo struct {
	mu    sync.Mutex
	items map[string]map[string]types.AttributeValue
}

func newFakeDynamo() *fakeDynamo {
	return &fakeDynamo{items: map[string]map[string]types.AttributeValue{}}
}

func (f *fakeDynamo) DescribeTable(context.Context, *dynamodb.DescribeTableInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error) {
	return &dynamodb.DescribeTableOutput{}, nil
}

func (f *fakeDynamo) GetItem(_ context.Context, in *dynamodb.GetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := in.Key["id"].(*types.AttributeValueMemberS).Value
	it, ok := f.items[id]
	if !ok {
		return &dynamodb.GetItemOutput{}, nil
	}
	return &dynamodb.GetItemOutput{Item: it}, nil
}

func (f *fakeDynamo) Query(_ context.Context, in *dynamodb.QueryInput, _ ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	scope := in.ExpressionAttributeValues[":scope"].(*types.AttributeValueMemberS).Value
	var items []map[string]types.AttributeValue
	for _, it := range f.items {
		if it["scope"].(*types.AttributeValueMemberS).Value == scope {
			items = append(items, it)
		}
	}
	return &dynamodb.QueryOutput{Items: items}, nil
}

func (f *fakeDynamo) PutItem(_ context.Context, in *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := in.Item["id"].(*types.AttributeValueMemberS).Value
	old, exists := f.items[id]
	if in.ConditionExpression != nil {
		cond := *in.ConditionExpression
		if cond == "attribute_not_exists(id)" && exists {
			return nil, &types.ConditionalCheckFailedException{}
		}
		if cond == "version = :expected" {
			want := in.ExpressionAttributeValues[":expected"].(*types.AttributeValueMemberN).Value
			if !exists || old["version"].(*types.AttributeValueMemberN).Value != want {
				return nil, &types.ConditionalCheckFailedException{}
			}
		}
	}
	f.items[id] = in.Item
	return &dynamodb.PutItemOutput{}, nil
}

func (f *fakeDynamo) DeleteItem(_ context.Context, in *dynamodb.DeleteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := in.Key["id"].(*types.AttributeValueMemberS).Value
	delete(f.items, id)
	return &dynamodb.DeleteItemOutput{}, nil
}

func TestDynamoDBRoundTripAndOptimisticLocking(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	backend, err := NewDynamoDB(newFakeDynamo(), "grexie-vault-test")
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(backend, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	type sample struct {
		Name string `json:"name"`
	}
	exp := time.Now().Add(time.Hour).Truncate(time.Millisecond)
	if err := store.Put(ctx, "identities", "rec-1", 0, sample{Name: "alpha"}, &exp); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if err := store.Put(ctx, "identities", "rec-1", 0, sample{Name: "dup"}, &exp); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate create, got %v", err)
	}
	var got sample
	ver, err := store.Get(ctx, "identities", "rec-1", &got)
	if err != nil || ver != 1 || got.Name != "alpha" {
		t.Fatalf("get mismatch: ver=%d got=%+v err=%v", ver, got, err)
	}
	if err := store.Put(ctx, "identities", "rec-1", 1, sample{Name: "beta"}, &exp); err != nil {
		t.Fatalf("cas update failed: %v", err)
	}
	if err := store.Put(ctx, "identities", "rec-1", 1, sample{Name: "stale"}, &exp); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on stale version, got %v", err)
	}
	docs, err := store.List(ctx, "identities")
	if err != nil || len(docs) != 1 {
		t.Fatalf("list mismatch: len=%d err=%v", len(docs), err)
	}
	var opened sample
	if err := store.Open(docs[0], &opened); err != nil || opened.Name != "beta" {
		t.Fatalf("open mismatch: got=%+v err=%v", opened, err)
	}
	if err := store.Delete(ctx, "identities", "rec-1"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if _, err := store.Get(ctx, "identities", "rec-1", &got); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
