
package sample

import "crypto/rsa"

func key() {
    _, _ = rsa.GenerateKey(rand.Reader, 2048)
}
