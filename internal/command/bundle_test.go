//go:build unix

package command

import "testing"

func TestParseBundleKey(t *testing.T) {
	tests := []struct {
		spec     string
		wantKind string
		wantType string
		wantName string
		wantMode string
		wantRole string
		wantNet  string
		wantErr  bool
	}{
		{spec: "ssh:timothy@behrsin.org", wantKind: "ssh", wantType: "ssh", wantName: "timothy@behrsin.org"},
		{spec: "age:work", wantKind: "age", wantType: "ssh", wantName: "work"},
		{spec: "aws:aws2026", wantKind: "aws-sts", wantType: "aws", wantName: "aws2026", wantMode: "sts"},
		{spec: "aws:aws2026:sts", wantKind: "aws-sts", wantType: "aws", wantName: "aws2026", wantMode: "sts"},
		{spec: "aws:aws2026:direct", wantKind: "credentials", wantType: "aws", wantName: "aws2026", wantMode: "direct"},
		{spec: "aws:aws2026:sts:arn:aws:iam::123456789012:role/deploy", wantKind: "aws-sts", wantType: "aws", wantName: "aws2026", wantMode: "sts", wantRole: "arn:aws:iam::123456789012:role/deploy"},
		{spec: "github:work", wantKind: "credentials", wantType: "github", wantName: "work"},
		{spec: "gh:work", wantKind: "credentials", wantType: "github", wantName: "work"},
		{spec: "docker:ghcr", wantKind: "credentials", wantType: "docker", wantName: "ghcr"},
		{spec: "cloudflare:prod", wantKind: "credentials", wantType: "cloudflare", wantName: "prod"},
		{spec: "credentials:acme:prod", wantKind: "credentials", wantType: "credentials", wantNet: "acme", wantName: "prod"},
		{spec: "aws:aws2026:sts:not-an-arn", wantErr: true},
		{spec: "unknown:foo", wantErr: true},
		{spec: "credentials", wantErr: true},
		{spec: "", wantErr: true},
	}

	for _, tc := range tests {
		got, err := parseBundleKey(tc.spec)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseBundleKey(%q): expected error, got %+v", tc.spec, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseBundleKey(%q): unexpected error: %v", tc.spec, err)
			continue
		}
		if got.Kind != tc.wantKind || got.IdentityType != tc.wantType || got.Identity != tc.wantName || got.AWSMode != tc.wantMode || got.RoleARN != tc.wantRole || got.Network != tc.wantNet {
			t.Errorf("parseBundleKey(%q) = %+v, want kind=%q type=%q name=%q mode=%q role=%q net=%q", tc.spec, got, tc.wantKind, tc.wantType, tc.wantName, tc.wantMode, tc.wantRole, tc.wantNet)
		}
	}
}
