
import * as crypto from "crypto";

export function digest(data: Buffer, name: string): Buffer {
    return crypto.createHash(name).update(data).digest();
}
