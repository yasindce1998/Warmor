package nodereceipt

import "github.com/yasindce1998/warmor/internal/crypto/publication"

// ManifestForPublication derives the receipt contract from verified signed
// data. Both the desired-publication reader and the active evaluator use it.
func ManifestForPublication(v publication.Verified) Manifest {
	p := v.Publication()
	sources := make([]Source, 0, len(p.Sources))
	for _, source := range p.Sources {
		sources = append(sources, Source(source))
	}
	return Manifest{
		Version: ManifestVersionSigned, PublicationEpoch: p.Epoch,
		Revision: p.Revision, Digest: p.ArtifactDigest, SnapshotDigest: p.SnapshotDigest,
		Compiler: p.Compiler, ArtifactCompiler: p.ArtifactCompiler, ABI: p.ABI,
		DefaultAction: p.DefaultAction, Posture: Posture(p.Posture), Sources: sources,
		SignedPublicationID: v.Checkpoint().ID,
	}
}
