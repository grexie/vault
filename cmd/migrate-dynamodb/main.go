package main

import (
	"context"
	"flag"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/grexie/vault/internal/cloudstore"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func main() {
	mongoURI := flag.String("mongo-uri", os.Getenv("MONGO_URI"), "MongoDB URI")
	mongoDB := flag.String("mongo-db", "grexie_vault", "MongoDB database")
	table := flag.String("dynamodb-table", "grexie-vault-prod", "DynamoDB table name")
	region := flag.String("region", "eu-west-1", "AWS region")
	flag.Parse()

	if *mongoURI == "" {
		log.Fatal("--mongo-uri is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	mc, err := mongo.Connect(options.Client().ApplyURI(*mongoURI))
	if err != nil {
		log.Fatalf("mongo connect: %v", err)
	}
	defer mc.Disconnect(context.Background())

	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(*region))
	if err != nil {
		log.Fatalf("aws config: %v", err)
	}
	dc := dynamodb.NewFromConfig(cfg)

	coll := mc.Database(*mongoDB).Collection("encrypted_records")
	cur, err := coll.Find(ctx, bson.M{})
	if err != nil {
		log.Fatalf("find encrypted_records: %v", err)
	}
	defer cur.Close(ctx)

	var copied, skippedExpired int
	now := time.Now()
	for cur.Next(ctx) {
		var doc cloudstore.Document
		if err := cur.Decode(&doc); err != nil {
			log.Fatalf("decode doc: %v", err)
		}
		if doc.ExpiresAt != nil && !now.Before(*doc.ExpiresAt) {
			skippedExpired++
			continue
		}
		item := map[string]types.AttributeValue{
			"id":      &types.AttributeValueMemberS{Value: doc.ID},
			"scope":   &types.AttributeValueMemberS{Value: doc.Scope},
			"version": &types.AttributeValueMemberN{Value: strconv.FormatInt(doc.Version, 10)},
			"payload": &types.AttributeValueMemberB{Value: doc.Payload},
		}
		if doc.ExpiresAt != nil {
			ms := doc.ExpiresAt.UnixMilli()
			item["expiresAtMs"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(ms, 10)}
			ttlSec := (ms + 999) / 1000
			if ttlSec > 0 {
				item["ttl"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(ttlSec, 10)}
			}
		}
		if _, err := dc.PutItem(ctx, &dynamodb.PutItemInput{
			TableName: aws.String(*table),
			Item:      item,
		}); err != nil {
			log.Fatalf("put item %s: %v", doc.ID, err)
		}
		copied++
	}
	if err := cur.Err(); err != nil {
		log.Fatalf("cursor err: %v", err)
	}
	log.Printf("vault migration complete: copied=%d skippedExpired=%d table=%s", copied, skippedExpired, *table)
}
