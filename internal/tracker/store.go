package tracker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

type Store struct {
	Client *mongo.Client
	DB     *mongo.Database
}

func Open(ctx context.Context, uri, database string) (*Store, error) {
	j := true
	client, err := mongo.Connect(options.Client().ApplyURI(uri).
		SetServerSelectionTimeout(5 * time.Second).
		SetBSONOptions(&options.BSONOptions{DefaultDocumentM: true}).
		SetReadConcern(readconcern.Majority()).
		SetWriteConcern(&writeconcern.WriteConcern{W: "majority", Journal: &j}))
	if err != nil {
		return nil, err
	}
	if err = client.Ping(ctx, readpref.Primary()); err != nil {
		_ = client.Disconnect(ctx)
		return nil, err
	}
	s := &Store{Client: client, DB: client.Database(database)}
	if err = s.indexes(ctx); err != nil {
		_ = client.Disconnect(ctx)
		return nil, err
	}
	return s, nil
}

func (s *Store) indexes(ctx context.Context) error {
	indexes := map[string][]mongo.IndexModel{
		"users": {
			{Keys: bson.D{{Key: "email", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "google_sub", Value: 1}}, Options: options.Index().SetUnique(true).SetPartialFilterExpression(bson.M{"google_sub": bson.M{"$type": "string"}})},
		},
		"devices": {
			{Keys: bson.D{{Key: "token_hash", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "owner_id", Value: 1}, {Key: "_id", Value: 1}}},
		},
		"sessions":          {{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"auth_limits":       {{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"device_challenges": {{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"google_challenges": {{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"events":            {{Keys: bson.D{{Key: "device", Value: 1}, {Key: "type", Value: 1}, {Key: "data.message_id", Value: 1}}}, {Keys: bson.D{{Key: "device", Value: 1}, {Key: "type", Value: 1}, {Key: "recorded_at", Value: 1}, {Key: "boot", Value: 1}, {Key: "seq", Value: 1}}}},
	}
	for name, models := range indexes {
		if _, err := s.DB.Collection(name).Indexes().CreateMany(ctx, models); err != nil {
			return err
		}
	}
	return nil
}

func secret(prefix string) string { return prefix + rand.Text() }

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

type Device struct {
	ID        string    `bson:"_id" json:"id"`
	OwnerID   string    `bson:"owner_id" json:"-"`
	Name      string    `bson:"name" json:"name"`
	SIMPhone  string    `bson:"sim_phone,omitempty" json:"sim_phone,omitempty"`
	TokenHash string    `bson:"token_hash" json:"-"`
	ClaimHash string    `bson:"claim_hash,omitempty" json:"-"`
	CreatedAt time.Time `bson:"created_at" json:"created_at"`
}

type Provisioned struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
	ClaimCode   string `json:"claim_code"`
}

func (s *Store) Provision(ctx context.Context, id string) (Provisioned, error) {
	if !devicePattern.MatchString(id) {
		return Provisioned{}, errors.New("device ID must be 12 lowercase hexadecimal characters")
	}
	p := Provisioned{id, secret("dev_"), secret("claim_")}
	_, err := s.DB.Collection("devices").InsertOne(ctx, Device{
		ID: id, TokenHash: digest(p.DeviceToken), ClaimHash: digest(p.ClaimCode), CreatedAt: time.Now().UTC(),
	})
	return p, err
}
