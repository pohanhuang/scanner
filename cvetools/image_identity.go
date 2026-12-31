package cvetools

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/scan"
	"github.com/neuvector/neuvector/share/scan/registry"
	"github.com/neuvector/neuvector/share/utils"
	"github.com/opencontainers/go-digest"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
)

const maxIdentityFileSize = 64 << 10

type identityManifest struct {
	digest string
	user   string
	layers []string // OCI order: base first
}

func readIdentityManifest(info *scan.ImageInfo, getConfig func(digest.Digest) (io.ReadCloser, error)) *identityManifest {
	if len(info.RawManifest) == 0 || digest.FromBytes(info.RawManifest).String() != info.Digest {
		return nil
	}
	var manifest imagespec.Manifest
	if err := json.Unmarshal(info.RawManifest, &manifest); err != nil || manifest.SchemaVersion != 2 || len(manifest.Layers) == 0 {
		return nil
	}
	if manifest.Config.MediaType != imagespec.MediaTypeImageConfig && manifest.Config.MediaType != registry.MediaTypeContainerImage ||
		manifest.Config.Digest.Validate() != nil || manifest.Config.Digest.Algorithm() != digest.SHA256 {
		return nil
	}
	layers := make([]string, 0, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		if layer.Digest.Validate() != nil || layer.Digest.Algorithm() != digest.SHA256 {
			return nil
		}
		layers = append(layers, layer.Digest.String())
	}
	reader, err := getConfig(manifest.Config.Digest)
	if err != nil {
		return nil
	}
	defer reader.Close()
	const maxConfigSize = 4 << 20
	data, err := io.ReadAll(io.LimitReader(reader, maxConfigSize+1))
	if err != nil || len(data) > maxConfigSize || digest.FromBytes(data) != manifest.Config.Digest {
		return nil
	}
	var config imagespec.Image
	if err := json.Unmarshal(data, &config); err != nil || config.OS != "linux" || !supportedImageUser(config.Config.User) {
		return nil
	}
	return &identityManifest{digest: info.Digest, user: config.Config.User, layers: layers}
}

func supportedImageUser(value string) bool {
	if value == "" {
		return true
	}
	user, group, hasGroup := strings.Cut(value, ":")
	return identityName.MatchString(user) && (!hasGroup || identityName.MatchString(group))
}

type layerIdentity struct {
	Unsupported                       bool `json:"unsupported,omitempty"`
	ClearEtc, ClearPasswd, ClearGroup bool
	HasPasswd, HasGroup               bool
	Users                             []*share.ImageUser `json:"users,omitempty"`
	RootGroupNames, RootGroupMembers  []string
	Symlinks, Parents                 []string
}

func (m *identityManifest) identity(records map[string]*LayerRecord) *share.ImageGroupIdentity {
	facts := &share.ImageGroupIdentity{ManifestDigest: m.digest, ConfigUser: m.user}
	symlinks := make(map[string]bool)
	for _, digest := range m.layers {
		record := records[digest]
		if record == nil || record.Identity == nil || record.Identity.Unsupported {
			return nil
		}
		layer := record.Identity
		for _, name := range layer.Symlinks {
			symlinks[name] = true
		}
		for _, parent := range layer.Parents {
			for parent != "." {
				if symlinks[parent] {
					return nil // do not infer a target for a write through a symlink
				}
				parent = path.Dir(parent)
			}
		}
		if layer.ClearEtc || layer.ClearPasswd || layer.HasPasswd {
			facts.Users = layer.Users
		}
		if layer.ClearEtc || layer.ClearGroup || layer.HasGroup {
			facts.RootGroupNames, facts.RootGroupMembers = layer.RootGroupNames, layer.RootGroupMembers
		}
	}
	return facts
}

// extractIdentityLayer gathers evidence in the existing extraction pass, but
// publishes it only if the complete compressed blob matches the manifest.
func extractIdentityLayer(dst string, reader io.Reader, expected digest.Digest) (int64, *layerIdentity, error) {
	verifier := expected.Verifier()
	stream := io.TeeReader(reader, verifier)
	layer := &layerIdentity{}
	var passwd, group bytes.Buffer
	parents, symlinks := map[string]bool{}, map[string]bool{}
	size, err := utils.ExtractArchiveWithObserver(dst, stream, -1, func(header *tar.Header) io.Writer {
		name, valid := identityLayerPath(header.Name)
		if !valid || len(parents)+len(symlinks) >= 32768 || layer.Unsupported {
			layer.Unsupported = true
			return nil
		}
		parents[path.Dir(name)] = true
		if header.Typeflag == tar.TypeSymlink {
			symlinks[name] = true
		}
		if header.Typeflag == tar.TypeLink {
			target, valid := identityLayerPath(header.Linkname)
			if !valid || target == "etc/passwd" || target == "etc/group" {
				layer.Unsupported = true
				return nil
			}
			parents[path.Dir(target)] = true
		}
		switch name {
		case ".wh.etc", ".wh..wh..opq", "etc/.wh..wh..opq", "etc/.wh.passwd", "etc/.wh.group":
			if header.Typeflag != tar.TypeReg || header.Size != 0 {
				layer.Unsupported = true
				return nil
			}
			switch name {
			case "etc/.wh.passwd":
				layer.ClearPasswd = true
			case "etc/.wh.group":
				layer.ClearGroup = true
			default:
				layer.ClearEtc = true
			}
		case ".", "etc":
			if header.Typeflag != tar.TypeDir {
				layer.Unsupported = true
			}
			for key := range header.PAXRecords {
				if strings.HasPrefix(key, "SCHILY.xattr.") {
					layer.Unsupported = true
				}
			}
		case "etc/passwd", "etc/group":
			if header.Typeflag != tar.TypeReg || header.Size > maxIdentityFileSize {
				layer.Unsupported = true
				return nil
			}
			if name == "etc/passwd" && !layer.HasPasswd {
				layer.HasPasswd = true
				return &passwd
			}
			if name == "etc/group" && !layer.HasGroup {
				layer.HasGroup = true
				return &group
			}
			layer.Unsupported = true // ambiguous duplicate entry
		}
		return nil
	})
	if err != nil {
		return size, nil, err
	}
	if _, err := io.Copy(io.Discard, stream); err != nil || !verifier.Verified() {
		return size, nil, nil // existing vulnerability scan does not use this evidence
	}
	if !parseIdentityFiles(layer, passwd.String(), group.String()) {
		layer.Unsupported = true
	}
	if !layer.Unsupported {
		layer.Parents, layer.Symlinks = slices.Sorted(maps.Keys(parents)), slices.Sorted(maps.Keys(symlinks))
	}
	return size, layer, nil
}

func identityLayerPath(name string) (string, bool) {
	for component := range strings.SplitSeq(name, "/") {
		if component == ".." {
			return "", false
		}
	}
	return path.Clean(name), !path.IsAbs(name) && len(name) <= 4096
}

var (
	identityName = regexp.MustCompile(`^[A-Za-z0-9_.-]+\$?$`)
	decimalID    = regexp.MustCompile(`^[0-9]+$`)
)

func identityID(value string) (int64, bool) {
	id, err := strconv.ParseUint(value, 10, 31)
	return int64(id), err == nil && decimalID.MatchString(value)
}

func parseIdentityFiles(layer *layerIdentity, passwd, group string) bool {
	// The scanner intentionally supports ordinary literal Unix account files.
	// Ambiguous data is unknown instead of being misclassified as safe.
	names, ids := map[string]bool{}, map[int64]bool{}
	for line := range strings.SplitSeq(passwd, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 || !identityName.MatchString(fields[0]) || decimalID.MatchString(fields[0]) {
			return false
		}
		uid, validUID := identityID(fields[2])
		gid, validGID := identityID(fields[3])
		if !validUID || !validGID || names[fields[0]] || ids[uid] {
			return false
		}
		names[fields[0]], ids[uid] = true, true
		layer.Users = append(layer.Users, &share.ImageUser{Name: fields[0], UID: uid, GID: gid})
	}
	for line := range strings.SplitSeq(group, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 4 || !identityName.MatchString(fields[0]) || decimalID.MatchString(fields[0]) {
			return false
		}
		gid, valid := identityID(fields[2])
		if !valid {
			return false
		}
		if gid == 0 {
			layer.RootGroupNames = append(layer.RootGroupNames, fields[0])
			if fields[3] != "" {
				for member := range strings.SplitSeq(fields[3], ",") {
					member = strings.TrimSpace(member)
					if !identityName.MatchString(member) {
						return false
					}
					layer.RootGroupMembers = append(layer.RootGroupMembers, member)
				}
			}
		}
	}
	return true
}
