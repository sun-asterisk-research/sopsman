package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/sun-asterisk-research/sopsman/internal/files"
	"github.com/sun-asterisk-research/sopsman/internal/secret"
)

// StatusOptions controls Status. Filters combine: a file is listed only when
// it passes every filter that is set.
type StatusOptions struct {
	// Decryptable keeps files the available keys can decrypt.
	Decryptable bool
	// Problems keeps files with an error, a plaintext that was never
	// encrypted, a stale encrypted file, or a plaintext that differs from its
	// encrypted content.
	Problems bool
	// Recipient keeps files the named recipient can decrypt, judged by the
	// encrypted file's key stanzas, or by the config when there is no
	// encrypted file yet.
	Recipient string
	// JSON prints a versioned JSON document instead of the table.
	JSON bool
}

// statusJSONVersion is bumped on any incompatible change to the JSON output.
const statusJSONVersion = 1

type statusJSON struct {
	Version int              `json:"version"`
	Files   []statusFileJSON `json:"files"`
}

type statusFileJSON struct {
	Path                string    `json:"path"`
	EncryptedPath       string    `json:"encrypted_path"`
	Rule                int       `json:"rule"`
	Recipients          []string  `json:"recipients"`
	EncryptedRecipients *[]string `json:"encrypted_recipients,omitempty"`
	Plaintext           string    `json:"plaintext"`
	Encrypted           string    `json:"encrypted"`
	Decrypt             string    `json:"decrypt"`
	Error               string    `json:"error,omitempty"`
}

// Status prints a table, or with opts.JSON a JSON document, describing every
// entry that passes the filters in opts. It never prints secret content.
func (e *Engine) Status(entries []files.Entry, opts StatusOptions) error {
	var recipientKeys []string
	if opts.Recipient != "" {
		if _, ok := e.Config.Recipients[opts.Recipient]; !ok {
			return fmt.Errorf("unknown recipient %q", opts.Recipient)
		}
		ks, err := secret.BuildKeys(e.Config.KeySpecs([]string{opts.Recipient}))
		if err != nil {
			return fmt.Errorf("recipient %q: %w", opts.Recipient, err)
		}
		recipientKeys = secret.KeyIDsOf(ks)
	}
	states := slices.DeleteFunc(parallel(e, entries, e.inspect), func(s fileState) bool {
		switch {
		case opts.Decryptable && s.decrypt != "yes":
			return true
		case opts.Problems && !s.problem():
			return true
		case opts.Recipient != "" && !s.readableBy(opts.Recipient, recipientKeys):
			return true
		}
		return false
	})
	if opts.JSON {
		return e.statusJSON(states)
	}
	w := tabwriter.NewWriter(e.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FILE\tRULE\tRECIPIENTS\tPLAINTEXT\tENCRYPTED\tDECRYPT")
	for _, s := range states {
		dec := s.decrypt
		if s.err != nil {
			dec = "error: " + firstLine(s.err.Error())
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\n", s.entry.Plain, s.entry.Rule+1,
			strings.Join(s.recipients, ","), s.plainState(), s.encState, dec)
	}
	return w.Flush()
}

func (e *Engine) statusJSON(states []fileState) error {
	doc := statusJSON{Version: statusJSONVersion, Files: []statusFileJSON{}}
	for _, s := range states {
		f := statusFileJSON{
			Path:          s.entry.Plain,
			EncryptedPath: s.entry.Enc,
			Rule:          s.entry.Rule + 1,
			Recipients:    append([]string{}, s.recipients...),
			Plaintext:     s.plainState(),
			Encrypted:     s.encState,
			Decrypt:       s.decrypt,
		}
		if s.enc && s.encState != "unknown" {
			names := e.keyNames(s.encKeys, nil)
			f.EncryptedRecipients = &names
		}
		if s.err != nil {
			// Only the first line, as in the table.
			f.Error = firstLine(s.err.Error())
		}
		doc.Files = append(doc.Files, f)
	}
	enc := json.NewEncoder(e.Out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func (s fileState) plainState() string {
	switch {
	case !s.plain:
		return "absent"
	case s.drift:
		return "modified"
	}
	return "present"
}

// problem reports whether check would flag the file, git checks aside.
func (s fileState) problem() bool {
	return s.err != nil || (s.plain && !s.enc) || strings.HasPrefix(s.encState, "stale") || s.drift
}

// readableBy reports whether the recipient can decrypt the file: by the
// encrypted file's key stanzas, which may lag behind the config, or by the
// config when no encrypted file exists.
func (s fileState) readableBy(name string, keyIDs []string) bool {
	if s.enc {
		return slices.ContainsFunc(keyIDs, func(id string) bool { return slices.Contains(s.encKeys, id) })
	}
	return slices.Contains(s.recipients, name)
}
