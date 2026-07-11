import type { Detector } from "./types.js";
import { openAccess } from "./openAccess.js";
import { publicRead } from "./publicRead.js";
import { publicWrite } from "./publicWrite.js";
import { authOnlyNotAuthz } from "./authOnlyNotAuthz.js";
import { missingTenancy } from "./missingTenancy.js";
import { unvalidatedWrite } from "./unvalidatedWrite.js";
import { recursiveWildcardOpen } from "./recursiveWildcardOpen.js";

/** Ordered list of all detectors (spec section 6). */
export const detectors: Detector[] = [
  openAccess,
  publicRead,
  publicWrite,
  authOnlyNotAuthz,
  missingTenancy,
  unvalidatedWrite,
  recursiveWildcardOpen,
];
