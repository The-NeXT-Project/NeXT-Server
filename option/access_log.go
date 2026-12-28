package option

// AccessLogOptions configures the optional connection access log, which records
// every allowed and refused proxied connection with its panel user ID, source
// address, destination, resolved IPs and sniffed host.
type AccessLogOptions struct {
	Disabled bool `json:"disabled,omitempty"`
	// Path writes the log to a self-rotating file. Empty logs to the main
	// logger at info level.
	Path string `json:"path,omitempty"`
	// MaxSizeMB rotates the file once it reaches this size (MiB). 0 uses the
	// default (50 MiB); a negative value disables size rotation.
	MaxSizeMB int `json:"max_size_mb,omitempty"`
	// MaxFiles is the maximum number of rotated files to keep. 0 uses the
	// default (14); a negative value disables count-based pruning.
	MaxFiles int `json:"max_files,omitempty"`
	// MaxAgeDays deletes rotated files older than this many days. 0 uses the
	// default (14); a negative value disables age-based pruning.
	MaxAgeDays int `json:"max_age_days,omitempty"`
	// NoCompress keeps rotated files uncompressed instead of gzipping them.
	NoCompress bool `json:"no_compress,omitempty"`
	// QueueSize bounds the in-memory channel feeding the writer goroutine.
	// 0 uses the default (4096). Entries are dropped rather than blocking
	// connections when the queue is full.
	QueueSize int `json:"queue_size,omitempty"`
}
