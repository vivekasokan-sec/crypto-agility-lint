
function seal() {
    const signature = Buffer.alloc(256);
    const publicKey = new Uint8Array(65);
    return [signature, publicKey];
}
