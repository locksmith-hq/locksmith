// Repositories that are scanned for secrets, and what was found.
import type { FindingDecision, FindingFilter, ScanFinding, ScanSettings, ScanSource } from "../types";
import type { Http } from "../http";

export interface ScanCalls {
  /** The repositories that are scanned, by name. */
  listScanSources(): Promise<ScanSource[]>;
  /** `owner/name` on GitHub. Nothing is read from it: its own workflow scans it. */
  createScanSource(name: string): Promise<ScanSource>;
  /** Its findings go with it. */
  deleteScanSource(sourceId: string): Promise<void>;
  /** One page of what scans found, newest first. */
  listScanFindings(filter: FindingFilter): Promise<{ items: ScanFinding[]; next?: string | null }>;
  getScanFinding(findingId: string): Promise<ScanFinding>;
  /** Closes a finding, or opens it again. */
  decideScanFinding(findingId: string, body: FindingDecision): Promise<ScanFinding>;
  getScanSettings(): Promise<ScanSettings>;
  setScanSettings(body: ScanSettings): Promise<ScanSettings>;
}

export const scanCalls = ({ c, run }: Http): ScanCalls => ({
  listScanSources: async () => (await run(c.GET("/v1/scan/sources"))).items,
  createScanSource: (name) => run(c.POST("/v1/scan/sources", { body: { name } })),
  deleteScanSource: async (source_id) => {
    await run(
      c.DELETE("/v1/scan/sources/{source_id}", {
        params: { path: { source_id } },
      }),
    );
  },
  listScanFindings: (query) => run(c.GET("/v1/scan/findings", { params: { query } })),
  getScanFinding: (finding_id) =>
    run(
      c.GET("/v1/scan/findings/{finding_id}", {
        params: { path: { finding_id } },
      }),
    ),
  decideScanFinding: (finding_id, body) =>
    run(
      c.PATCH("/v1/scan/findings/{finding_id}", {
        params: { path: { finding_id } },
        body,
      }),
    ),
  getScanSettings: () => run(c.GET("/v1/scan/settings")),
  setScanSettings: (body) => run(c.PUT("/v1/scan/settings", { body })),
});
