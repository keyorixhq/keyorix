//go:build !noaws

package connect

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const awssmReplyValid = `{"ARN":"arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db-AbCdEf","Name":"app/db","SecretString":"s3cr3t","VersionId":"v1","VersionStages":["AWSCURRENT"],"CreatedDate":1.7e9}`

func init() {
	registerReplyTarget(replyTarget{
		name: "awssm.GetSecret", valid: awssmReplyValid,
		errBody: `{"__type":"AccessDeniedException","message":"denied"}`,
		byDesign: map[string]string{
			"$.SecretString enum": "SecretString is the stored value, opaque payload",
		},
		call: func(t *testing.T, m *hostile.ReplyMutation) hostile.ReplyOutcome {
			var cur atomic.Pointer[hostile.ReplyMutation]
			cur.Store(m)
			srv := replyServer(t, map[string]string{"get": awssmReplyValid}, func(*http.Request) string { return "get" }, "get", &cur)
			cl := secretsmanager.New(secretsmanager.Options{
				Region:       "us-east-1",
				Credentials:  credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "example-secret-key", ""),
				BaseEndpoint: aws.String(srv.URL),
				HTTPClient:   srv.Client(),
				Retryer:      aws.NopRetryer{},
			})
			c := NewAWSSecretsManagerConnector("t", "us-east-1", "", nil)
			c.newClient = func(_ context.Context, _ string) (smSecretGetter, error) { return cl, nil }
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var o hostile.ReplyOutcome
			o.Got, o.Err = c.GetSecret(ctx, "app/db")
			cur.Store(nil)
			o.After, o.AfterErr = c.GetSecret(ctx, "app/db")
			return o
		},
	})
}
