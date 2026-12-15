
import * as crypto from "crypto";

export function digest(data: Buffer): Buffer {
    return crypto.createHash("sha256").update(data).digest();
}
