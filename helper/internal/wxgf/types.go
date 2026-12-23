package wxgf

type Format struct {
	Header []byte
	AesKey []byte
	Ext    string
}

var (
	JPG  = Format{Header: []byte{0xFF, 0xD8, 0xFF}, Ext: "jpg"}
	PNG  = Format{Header: []byte{0x89, 0x50, 0x4E, 0x47}, Ext: "png"}
	WXGF = Format{Header: []byte("wxgf"), Ext: "wxgf"}
)
