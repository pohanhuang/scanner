package cvetools

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/neuvector/neuvector/share/scan"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

func TestImageGroupIdentityLayers(t *testing.T) {
	const passwd = "root:x:0:0::/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/sh\n"
	const group = "root:x:0:node\nnode:x:1000:\n"
	base := testIdentityLayer(t, []identityFile{{"etc/passwd", passwd, tar.TypeReg}, {"etc/group", group, tar.TypeReg}})
	for _, tc := range []struct {
		name    string
		files   []identityFile
		known   bool
		members []string
		users   int
	}{
		{"merge group from base", nil, true, []string{"node"}, 2},
		{"replace group", []identityFile{{"etc/group", "root:x:0:\n", tar.TypeReg}}, true, nil, 2},
		{"whiteout file", []identityFile{{"etc/.wh.group", "", tar.TypeReg}}, true, nil, 2},
		{"opaque directory", []identityFile{{"etc/.wh..wh..opq", "", tar.TypeReg}}, true, nil, 0},
		{"opaque directory with replacement", []identityFile{{"etc/group", group, tar.TypeReg}, {"etc/.wh..wh..opq", "", tar.TypeReg}}, true, []string{"node"}, 0},
		{"unlink etc", []identityFile{{".wh.etc", "", tar.TypeReg}}, true, nil, 0},
		{"group symlink", []identityFile{{"etc/group", "", tar.TypeSymlink}}, false, nil, 0},
		{"writes through a directory symlink are unknown", []identityFile{{"alias", "", tar.TypeSymlink}, {"alias/group", group, tar.TypeReg}}, false, nil, 0},
		{"malformed group", []identityFile{{"etc/group", "root:x:bad:node\n", tar.TypeReg}}, false, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			top := testIdentityLayer(t, tc.files)
			image := &identityManifest{digest: "test", user: "node", layers: []string{"base", "top"}}
			facts := image.identity(map[string]*LayerRecord{
				"base": {Identity: base}, "top": {Identity: top},
			})
			if !tc.known {
				require.Nil(t, facts)
				return
			}
			require.NotNil(t, facts)
			require.Equal(t, tc.members, facts.RootGroupMembers)
			require.Len(t, facts.Users, tc.users)
		})
	}
	image := &identityManifest{layers: []string{"not-verified"}}
	require.Nil(t, image.identity(nil))
}

func TestImageGroupIdentityRejectsUnverifiedManifest(t *testing.T) {
	body := []byte(`{"schemaVersion":2,"manifests":[{"digest":"sha256:example"}]}`)
	called := false
	getConfig := func(digest.Digest) (io.ReadCloser, error) { called = true; return nil, nil }
	require.Nil(t, readIdentityManifest(&scan.ImageInfo{RawManifest: body, Digest: digest.FromBytes(body).String()}, getConfig))
	require.Nil(t, readIdentityManifest(&scan.ImageInfo{RawManifest: body, Digest: digest.FromString("other bytes").String()}, getConfig))
	require.False(t, called)
}

func TestImageGroupIdentityRequiresExactConfig(t *testing.T) {
	config := `{"os":"linux","config":{"User":"node:1000"}}`
	layerDigest := digest.FromString("layer")
	body := []byte(fmt.Sprintf(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q},"layers":[{"digest":%q}]}`, digest.FromString(config), layerDigest))
	info := &scan.ImageInfo{RawManifest: body, Digest: digest.FromBytes(body).String()}
	verified := readIdentityManifest(info, func(dg digest.Digest) (io.ReadCloser, error) {
		require.Equal(t, digest.FromString(config), dg)
		return io.NopCloser(strings.NewReader(config)), nil
	})
	require.NotNil(t, verified)
	require.Equal(t, "node:1000", verified.user)
	require.Equal(t, []string{layerDigest.String()}, verified.layers)
	changed := readIdentityManifest(info, func(digest.Digest) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(strings.ReplaceAll(config, "node:1000", "root"))), nil
	})
	require.Nil(t, changed)
}

func TestImageGroupIdentityRequiresExactLayer(t *testing.T) {
	var body bytes.Buffer
	tw := tar.NewWriter(&body)
	require.NoError(t, tw.Close())
	_, facts, err := extractIdentityLayer(t.TempDir(), bytes.NewReader(body.Bytes()), digest.FromString("different layer"))
	require.NoError(t, err)
	require.Nil(t, facts)
}

type identityFile struct {
	name, body string
	kind       byte
}

func testIdentityLayer(t *testing.T, files []identityFile) *layerIdentity {
	t.Helper()
	var body bytes.Buffer
	tw := tar.NewWriter(&body)
	for _, file := range files {
		h := &tar.Header{Name: file.name, Mode: 0o644, Typeflag: file.kind, Size: int64(len(file.body))}
		if file.kind == tar.TypeSymlink {
			h.Linkname = "elsewhere"
		}
		require.NoError(t, tw.WriteHeader(h))
		_, err := io.WriteString(tw, file.body)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	id := digest.FromBytes(body.Bytes())
	_, facts, err := extractIdentityLayer(t.TempDir(), bytes.NewReader(body.Bytes()), id)
	require.NoError(t, err)
	require.NotNil(t, facts)
	return facts
}
