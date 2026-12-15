
package sample

type Token struct {
    Alg       string `json:"alg"`
    Signature []byte `json:"sig"`
}
