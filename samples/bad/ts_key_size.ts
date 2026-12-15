
import * as crypto from "crypto";

export function material(): void {
    crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
}
