
function legacy(data) {
    return crypto.createHash("md5").update(data).digest();
}
