import type { Detector } from "./types.js";
import { openAccess } from "./openAccess.js";

/**
 * Ordered list of all detectors. Detectors are added milestone by
 * milestone (M2: OPEN_ACCESS, M3: the rest).
 */
export const detectors: Detector[] = [openAccess];
