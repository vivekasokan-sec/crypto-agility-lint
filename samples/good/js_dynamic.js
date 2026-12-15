
function digest(data, name) {
    return crypto.createHash(name).update(data).digest();
}
