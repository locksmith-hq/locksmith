// Repositories that are scanned for secrets.
import { api } from "./ids";
import type { FindingDecision, FindingFilter, ScanSettings } from "@locksmith/control-plane-client";

export const scanChanges = {
  listScanSources() {
    return api!.listScanSources();
  },
  createScanSource(name: string) {
    return api!.createScanSource(name);
  },
  deleteScanSource(sourceId: string) {
    return api!.deleteScanSource(sourceId);
  },
  listScanFindings(filter: FindingFilter) {
    return api!.listScanFindings(filter);
  },
  getScanFinding(findingId: string) {
    return api!.getScanFinding(findingId);
  },
  decideScanFinding(findingId: string, body: FindingDecision) {
    return api!.decideScanFinding(findingId, body);
  },
  getScanSettings() {
    return api!.getScanSettings();
  },
  setScanSettings(body: ScanSettings) {
    return api!.setScanSettings(body);
  },
};
