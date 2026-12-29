package mocktally_test

import (
	"context"
	"testing"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

func TestMockTallyAllWireEncodingsAndFixtures(t *testing.T) {
	ctx := context.Background()
	encodings := []mocktally.WireEncoding{
		mocktally.EncodingUTF16LEBOM,
		mocktally.EncodingUTF16BEBOM,
		mocktally.EncodingUTF8BOM,
		mocktally.EncodingBOMless16LE,
		mocktally.EncodingUTF8Plain,
	}

	for _, enc := range encodings {
		t.Run(string(enc), func(t *testing.T) {
			srv := mocktally.New()
			defer srv.Close()
			srv.Encoding = enc

			client := srv.NewClient(0)
			env, err := client.StartupProbe(ctx)
			if err != nil {
				t.Fatalf("StartupProbe (%s) failed: %v", enc, err)
			}
			if env.SchemaProfile != tally.SchemaPrime3Plus {
				t.Fatalf("unexpected profile %s", env.SchemaProfile)
			}

			rawCo, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
			if err != nil {
				t.Fatalf("CompanyDiscovery (%s) failed: %v", enc, err)
			}
			cos, err := parsers.ParseCompanies(rawCo)
			if err != nil || len(cos) != 1 || cos[0].CompanyNumber != "100001" {
				t.Fatalf("ParseCompanies (%s) failed: cos=%+v err=%v", enc, cos, err)
			}
		})
	}
}
