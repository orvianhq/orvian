# ORV-001 synthetic lockfile fixtures

18 before/after `package-lock.json` pairs from Orvian Research's ORV-001 study (`orvianhq/orvian-research`, exported by `scripts/export_fixture_dataset.py`, dataset version 1.0.0). `labels.json` holds the expected labels. The files are inert test data: dummy digests and no code. Never install them.

`orv001Synthetic.test.ts` checks that `orvian compare --local-only` reports every anomaly fixture and none of the plain benign ones. The fixtures were written knowing what Orvian checks, so passing them confirms Orvian's documented scope; it does not estimate how often Orvian catches real tampering.

Update these files only by re-exporting a new dataset version; do not edit them by hand.
