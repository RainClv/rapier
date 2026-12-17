package db

// TrafficShot is one prepared HTTP exchange for docx evidence-screenshot
// rendering (P8-2). Lives in db so DBFinding can carry it without depending on
// report; report imports db. Bodies are raw recorded bytes, head is the
// first line + headers. The server layer loads bodies from the evidence store.
//
// The renderer draws these into a PNG shaped like the 流量 module's packet
// pane (title + URL + request/response tabs + line-numbered packet view), so
// the fields mirror what that pane shows: binding id, role/note, byte totals.
type TrafficShot struct {
	BindingID       int64
	SourceTrafficID string // 源流量 ID：与 ReproductionStep.TrafficID 对应，用于一步一图
	Role            string // baseline | proof | verification | supporting
	Note            string // how this exchange supports the finding
	Method          string
	URL             string
	Status          int
	ReqHead         string
	RespHead        string
	ReqBody         []byte
	RespBody        []byte
	ReqTotal        int // recorded body length in bytes (before preview cap)
	RespTotal       int
	// PNG is the real UI screenshot captured by the front end (P8-2). When
	// non-nil it wins over the server-side vector rendering: the docx embed
	// uses these exact pixels. Only populated for export.
	PNG []byte
}
