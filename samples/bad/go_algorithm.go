
package sample

import "crypto/sha256"

func Sum(data []byte) [32]byte {
    return sha256.Sum256(data)
}
