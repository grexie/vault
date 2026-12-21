//go:build unix

package command

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/grexie/vault/internal/identity"
)

const fortImportMaxBytes = 65536

func importFortitudeVault(ctx context.Context, o vaultOptions, args []string) error {
	f := flags("import fortitude")
	// Invalid options must not echo accidentally supplied key material.
	f.SetOutput(io.Discard)
	name := f.String("name", o.Identity, "new identity name (required)")
	network := f.String("network", "mainnet", "Fortitude network (mainnet or testnet)")
	stdin := f.Bool("stdin", false, "read a Fortitude shielded wallet JSON from stdin (required)")
	address := f.String("address", "", "expected public fort1... display ID or forts1:... receiving address")
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			f.SetOutput(os.Stderr)
			f.PrintDefaults()
			return nil
		}
		return errors.New("invalid Fortitude import options; use --name NAME --stdin [--network mainnet|testnet] [--address FORT1_OR_FORTS1]")
	}
	if !*stdin || *name == "" || f.NArg() != 0 {
		return errors.New("usage: vault import fortitude --name NAME --stdin [--network mainnet|testnet] [--address FORT1_OR_FORTS1]; supply wallet JSON only on stdin")
	}
	client, e := loadVault(o)
	if e != nil {
		return e
	}
	record, e := readFortitudeImport(os.Stdin, *name, *network, *address)
	if e != nil {
		return e
	}
	defer clear(record.Secret)
	fmt.Fprintf(os.Stderr, "Import Fortitude shielded wallet: %s · %s · sha3=%s\n", record.Name, record.Address, record.AddressHash)
	return approveIdentityImport(ctx, client, o, record)
}

func readFortitudeImport(input io.Reader, name, network, expectedAddress string) (identity.Record, error) {
	if file, ok := input.(*os.File); ok {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return identity.Record{}, errors.New("pipe the Fortitude wallet JSON to stdin; interactive input could expose secrets in the terminal")
		}
	}
	if err := identity.ValidateFortitudeNetwork(network); err != nil {
		return identity.Record{}, err
	}
	expected := strings.TrimSpace(expectedAddress)
	var expectedDisplayID string
	var expectedReceiving string
	if expected != "" {
		if strings.HasPrefix(expected, "forts1:") {
			parsed, err := identity.ParseFortitudeReceivingAddress(expected)
			if err != nil {
				return identity.Record{}, errors.New("--address must be a valid canonical fort1... display ID or forts1:... receiving address")
			}
			expectedReceiving = parsed.ReceivingAddress
			expectedDisplayID = parsed.DisplayID
		} else {
			if err := identity.ValidateFortitudeDisplayID(expected); err != nil {
				return identity.Record{}, errors.New("--address must be a valid canonical fort1... display ID or forts1:... receiving address")
			}
			expectedDisplayID = expected
		}
	}
	raw, e := io.ReadAll(io.LimitReader(input, fortImportMaxBytes+1))
	defer clear(raw)
	if e != nil || len(raw) > fortImportMaxBytes {
		return identity.Record{}, errors.New("could not read Fortitude wallet; stdin is limited to 65536 bytes")
	}
	record, e := identity.Import(name, "fortitude", network, raw, nil)
	if e != nil {
		return identity.Record{}, e
	}
	if expectedReceiving != "" && record.PublicKey != expectedReceiving {
		clear(record.Secret)
		return identity.Record{}, errors.New("wallet does not match the expected Fortitude forts1: receiving address")
	}
	if expectedDisplayID != "" && record.Address != expectedDisplayID {
		clear(record.Secret)
		return identity.Record{}, errors.New("wallet does not match the expected Fortitude fort1 display ID")
	}
	return record, nil
}
