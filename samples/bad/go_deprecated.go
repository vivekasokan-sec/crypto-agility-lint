
package sample

import (
    "crypto/des"
    "crypto/md5"
)

func legacy(data []byte) {
    sum := md5.Sum(data)
    _, _ = des.NewCipher(sum[:8])
}
