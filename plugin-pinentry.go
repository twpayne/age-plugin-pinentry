package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/twpayne/go-pinentry/v4"
)

const usage = `age-plugin-pinentry is an age plugin that enables interactive
passphrase-based encryption and decryption using GnuPG's Pinentry.`

func main() {
	flag.Usage = func() { fmt.Fprintf(os.Stderr, "%s\n", usage) }

	p, err := plugin.New("pinentry")
	if err != nil {
		log.Fatal(err)
	}
	p.HandleIdentityAsRecipient(func(data []byte) (age.Recipient, error) {
		if len(data) != 0 {
			return nil, errors.New("pinentry identity does not take any payload")
		}
		pass, err := passphrase()
		if err != nil {
			return nil, err
		}
		r, err := age.NewScryptRecipient(pass)
		if err != nil {
			return nil, fmt.Errorf("failed to create scrypt recipient: %v", err)
		}
		return r, nil
	})
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		if len(data) != 0 {
			return nil, errors.New("pinentry identity does not take any payload")
		}
		pass, err := passphrase()
		if err != nil {
			return nil, err
		}
		return &pinentryIdentity{password: pass}, nil
	})
	os.Exit(p.Main())
}

type pinentryIdentity struct {
	password string
}

func (i *pinentryIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	for _, s := range stanzas {
		if s.Type == "scrypt" && len(stanzas) != 1 {
			return nil, errors.New("an scrypt recipient must be the only one")
		}
	}
	if len(stanzas) != 1 || stanzas[0].Type != "scrypt" {
		// Don't fallback to other identities, this plugin should mostly be used
		// in isolation, from the CLI.
		return nil, errors.New("file is not passphrase-encrypted")
	}
	ii, err := age.NewScryptIdentity(i.password)
	if err != nil {
		return nil, err
	}
	fileKey, err := ii.Unwrap(stanzas)
	if errors.Is(err, age.ErrIncorrectIdentity) {
		// ScryptIdentity returns ErrIncorrectIdentity to make it possible to
		// try multiple passphrases from the API. If a user is invoking this
		// plugin, it's safe to say they expect it to be the only mechanism to
		// decrypt a passphrase-protected file.
		return nil, errors.New("incorrect passphrase")
	}
	return fileKey, err
}

func passphrase() (string, error) {
	client, err := pinentry.NewClient(
		pinentry.WithBinaryNameFromGnuPGAgentConf(),
		pinentry.WithGPGTTY(),
		pinentry.WithPrompt("Passphrase"),
		pinentry.WithTitle("age"),
	)
	if err != nil {
		return "", err
	}
	defer client.Close()

	result, err := client.GetPIN()
	if err != nil {
		return "", fmt.Errorf("pinentry error: %w", err)
	}
	return result.PIN, nil
}
