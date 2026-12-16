//! Точные байты и время изменения из ngx_http_empty_gif_module.

/// Минимальный прозрачный GIF 1x1 (43 байта) из исходников nginx.
pub const EMPTY_GIF: [u8; 43] = [
    b'G', b'I', b'F', b'8', b'9', b'a', // header
    0x01, 0x00, // logical screen width
    0x01, 0x00, // logical screen height
    0x80, // global 1-bit color table
    0x01, // background color #1
    0x00, // no aspect ratio
    0x00, 0x00, 0x00, // #0: black
    0xff, 0xff, 0xff, // #1: white
    0x21, // extension introducer
    0xf9, // graphic control label
    0x04, // block size
    0x01, // transparent color is given
    0x00, 0x00, // delay time
    0x01, // transparent color #1
    0x00, // block terminator
    0x2c, // image separator
    0x00, 0x00, // image left position
    0x00, 0x00, // image top position
    0x01, 0x00, // image width
    0x01, 0x00, // image height
    0x00, // no local color table, no interlaced
    0x02, // LZW minimum code size
    0x02, // block size
    0x4c, 0x01, // compressed bytes
    0x00, // block terminator
    0x3b, // trailer
];

/// `r->headers_out.last_modified_time = 23349600` (1970-09-28 06:00:00 GMT).
pub const EMPTY_GIF_MODIFIED: i64 = 23_349_600;
