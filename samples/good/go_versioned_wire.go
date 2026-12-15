
package sample

type Token struct {
    FormatVersion int    `json:"format_version"`
    Alg           string `json:"alg"`
    Signature     []byte `json:"sig"`
}
