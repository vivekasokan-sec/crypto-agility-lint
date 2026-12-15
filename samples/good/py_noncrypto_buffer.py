
def thumb() -> bytearray:
    thumbnail = bytearray(256)
    pixels = bytes(512)
    digest = bytearray(32)
    return thumbnail + pixels + digest
