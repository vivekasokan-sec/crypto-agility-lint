
export interface Token {
    format_version: number;
    alg: string;
    signature: Uint8Array;
}
