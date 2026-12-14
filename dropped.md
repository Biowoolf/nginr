# Снято: память и буферы

Размеры пулов, хэш-бакетов, сокетов и внутренних буферов, sendfile, directio, aio, кэш открытых файлов. Лимиты вроде `client_max_body_size` и `proxy_max_temp_file_size` сюда не входят: это ограничение для клиента, а не раскладка памяти.

## ngx_http_core_module

Страница: https://nginx.org/en/docs/http/ngx_http_core_module.html

- `aio` — снят: память и буферы — открытый код. Синтаксис: `aio on | off | threads[=pool];` По умолчанию: aio off;. Контекст: http, server, location.
- `aio_write` — снят: память и буферы — открытый код. Синтаксис: `aio_write on | off;` По умолчанию: aio_write off;. Контекст: http, server, location.
- `client_body_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `client_body_buffer_size size;` По умолчанию: client_body_buffer_size 8k|16k;. Контекст: http, server, location.
- `client_body_in_single_buffer` — снят: память и буферы — открытый код. Синтаксис: `client_body_in_single_buffer on | off;` По умолчанию: client_body_in_single_buffer off;. Контекст: http, server, location.
- `client_header_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `client_header_buffer_size size;` По умолчанию: client_header_buffer_size 1k;. Контекст: http, server.
- `connection_pool_size` — снят: память и буферы — открытый код. Синтаксис: `connection_pool_size size;` По умолчанию: connection_pool_size 256|512;. Контекст: http, server.
- `directio` — снят: память и буферы — открытый код. Синтаксис: `directio size | off;` По умолчанию: directio off;. Контекст: http, server, location.
- `directio_alignment` — снят: память и буферы — открытый код. Синтаксис: `directio_alignment size;` По умолчанию: directio_alignment 512;. Контекст: http, server, location.
- `large_client_header_buffers` — снят: память и буферы — открытый код. Синтаксис: `large_client_header_buffers number size;` По умолчанию: large_client_header_buffers 4 8k;. Контекст: http, server.
- `open_file_cache` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache off; open_file_cache max=N [inactive=time];` По умолчанию: open_file_cache off;. Контекст: http, server, location.
- `open_file_cache_errors` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache_errors on | off;` По умолчанию: open_file_cache_errors off;. Контекст: http, server, location.
- `open_file_cache_min_uses` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache_min_uses number;` По умолчанию: open_file_cache_min_uses 1;. Контекст: http, server, location.
- `open_file_cache_valid` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache_valid time;` По умолчанию: open_file_cache_valid 60s;. Контекст: http, server, location.
- `output_buffers` — снят: память и буферы — открытый код. Синтаксис: `output_buffers number size;` По умолчанию: output_buffers 2 32k;. Контекст: http, server, location.
- `postpone_output` — снят: память и буферы — открытый код. Синтаксис: `postpone_output size;` По умолчанию: postpone_output 1460;. Контекст: http, server, location.
- `read_ahead` — снят: память и буферы — открытый код. Синтаксис: `read_ahead size;` По умолчанию: read_ahead 0;. Контекст: http, server, location.
- `request_pool_size` — снят: память и буферы — открытый код. Синтаксис: `request_pool_size size;` По умолчанию: request_pool_size 4k;. Контекст: http, server.
- `send_lowat` — снят: память и буферы — открытый код. Синтаксис: `send_lowat size;` По умолчанию: send_lowat 0;. Контекст: http, server, location.
- `sendfile` — снят: память и буферы — открытый код. Синтаксис: `sendfile on | off;` По умолчанию: sendfile off;. Контекст: http, server, location, if in location.
- `sendfile_max_chunk` — снят: память и буферы — открытый код. Синтаксис: `sendfile_max_chunk size;` По умолчанию: sendfile_max_chunk 2m;. Контекст: http, server, location.
- `server_names_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_bucket_size size;` По умолчанию: server_names_hash_bucket_size 32|64|128;. Контекст: http.
- `server_names_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_max_size size;` По умолчанию: server_names_hash_max_size 512;. Контекст: http.
- `subrequest_output_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `subrequest_output_buffer_size size;` По умолчанию: subrequest_output_buffer_size 4k|8k;. Контекст: http, server, location.
- `types_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `types_hash_bucket_size size;` По умолчанию: types_hash_bucket_size 64;. Контекст: http, server, location.
- `types_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `types_hash_max_size size;` По умолчанию: types_hash_max_size 1024;. Контекст: http, server, location.
- `variables_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `variables_hash_bucket_size size;` По умолчанию: variables_hash_bucket_size 64;. Контекст: http.
- `variables_hash_max_size` — снят: память и буферы — открытый код, в описании есть возможности Plus. Синтаксис: `variables_hash_max_size size;` По умолчанию: variables_hash_max_size 1024;. Контекст: http.

## ngx_http_db_module

Страница: https://nginx.org/en/docs/http/ngx_http_db_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `db_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `db_buffer_size size;` По умолчанию: db_buffer_size 4k|8k;. Контекст: http, server, location.

## ngx_http_f4f_module

Страница: https://nginx.org/en/docs/http/ngx_http_f4f_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `f4f_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `f4f_buffer_size size;` По умолчанию: f4f_buffer_size 512k;. Контекст: http, server, location.

## ngx_http_fastcgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html

- `fastcgi_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_buffer_size size;` По умолчанию: fastcgi_buffer_size 4k|8k;. Контекст: http, server, location.
- `fastcgi_buffers` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_buffers number size;` По умолчанию: fastcgi_buffers 8 4k|8k;. Контекст: http, server, location.
- `fastcgi_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_busy_buffers_size size;` По умолчанию: fastcgi_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `fastcgi_send_lowat` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_send_lowat size;` По умолчанию: fastcgi_send_lowat 0;. Контекст: http, server, location.
- `fastcgi_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_temp_file_write_size size;` По умолчанию: fastcgi_temp_file_write_size 8k|16k;. Контекст: http, server, location.

## ngx_http_grpc_module

Страница: https://nginx.org/en/docs/http/ngx_http_grpc_module.html

- `grpc_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `grpc_buffer_size size;` По умолчанию: grpc_buffer_size 4k|8k;. Контекст: http, server, location.
- `grpc_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `grpc_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `grpc_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `grpc_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_gunzip_module

Страница: https://nginx.org/en/docs/http/ngx_http_gunzip_module.html

- `gunzip_buffers` — снят: память и буферы — открытый код. Синтаксис: `gunzip_buffers number size;` По умолчанию: gunzip_buffers 32 4k|16 8k;. Контекст: http, server, location.

## ngx_http_gzip_module

Страница: https://nginx.org/en/docs/http/ngx_http_gzip_module.html

- `gzip_buffers` — снят: память и буферы — открытый код. Синтаксис: `gzip_buffers number size;` По умолчанию: gzip_buffers 32 4k|16 8k;. Контекст: http, server, location.

## ngx_http_hls_module

Страница: https://nginx.org/en/docs/http/ngx_http_hls_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `hls_buffers` — снят: память и буферы — NGINX Plus. Синтаксис: `hls_buffers number size;` По умолчанию: hls_buffers 8 2m;. Контекст: http, server, location.
- `hls_mp4_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `hls_mp4_buffer_size size;` По умолчанию: hls_mp4_buffer_size 512k;. Контекст: http, server, location.
- `hls_mp4_max_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `hls_mp4_max_buffer_size size;` По умолчанию: hls_mp4_max_buffer_size 10m;. Контекст: http, server, location.

## ngx_http_image_filter_module

Страница: https://nginx.org/en/docs/http/ngx_http_image_filter_module.html

- `image_filter_buffer` — снят: память и буферы — открытый код. Синтаксис: `image_filter_buffer size;` По умолчанию: image_filter_buffer 1M;. Контекст: http, server, location.

## ngx_http_log_module

Страница: https://nginx.org/en/docs/http/ngx_http_log_module.html

- `open_log_file_cache` — снят: память и буферы — открытый код. Синтаксис: `open_log_file_cache max=N [inactive=time] [min_uses=N] [valid=time]; open_log_file_cache off;` По умолчанию: open_log_file_cache off;. Контекст: http, server, location.

## ngx_http_map_module

Страница: https://nginx.org/en/docs/http/ngx_http_map_module.html

- `map_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_bucket_size size;` По умолчанию: map_hash_bucket_size 32|64|128;. Контекст: http.
- `map_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_max_size size;` По умолчанию: map_hash_max_size 2048;. Контекст: http.

## ngx_http_memcached_module

Страница: https://nginx.org/en/docs/http/ngx_http_memcached_module.html

- `memcached_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `memcached_buffer_size size;` По умолчанию: memcached_buffer_size 4k|8k;. Контекст: http, server, location.

## ngx_http_mp4_module

Страница: https://nginx.org/en/docs/http/ngx_http_mp4_module.html

- `mp4_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `mp4_buffer_size size;` По умолчанию: mp4_buffer_size 512K;. Контекст: http, server, location.
- `mp4_max_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `mp4_max_buffer_size size;` По умолчанию: mp4_max_buffer_size 10M;. Контекст: http, server, location.

## ngx_http_proxy_module

Страница: https://nginx.org/en/docs/http/ngx_http_proxy_module.html

- `proxy_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffer_size size;` По умолчанию: proxy_buffer_size 4k|8k;. Контекст: http, server, location.
- `proxy_buffers` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffers number size;` По умолчанию: proxy_buffers 8 4k|8k;. Контекст: http, server, location.
- `proxy_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_busy_buffers_size size;` По умолчанию: proxy_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `proxy_headers_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_headers_hash_bucket_size size;` По умолчанию: proxy_headers_hash_bucket_size 64;. Контекст: http, server, location.
- `proxy_headers_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_headers_hash_max_size size;` По умолчанию: proxy_headers_hash_max_size 512;. Контекст: http, server, location.
- `proxy_send_lowat` — снят: память и буферы — открытый код. Синтаксис: `proxy_send_lowat size;` По умолчанию: proxy_send_lowat 0;. Контекст: http, server, location.
- `proxy_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `proxy_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `proxy_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_temp_file_write_size size;` По умолчанию: proxy_temp_file_write_size 8k|16k;. Контекст: http, server, location.

## ngx_http_referer_module

Страница: https://nginx.org/en/docs/http/ngx_http_referer_module.html

- `referer_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `referer_hash_bucket_size size;` По умолчанию: referer_hash_bucket_size 64;. Контекст: server, location.
- `referer_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `referer_hash_max_size size;` По умолчанию: referer_hash_max_size 2048;. Контекст: server, location.

## ngx_http_scgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_scgi_module.html

- `scgi_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `scgi_buffer_size size;` По умолчанию: scgi_buffer_size 4k|8k;. Контекст: http, server, location.
- `scgi_buffers` — снят: память и буферы — открытый код. Синтаксис: `scgi_buffers number size;` По умолчанию: scgi_buffers 8 4k|8k;. Контекст: http, server, location.
- `scgi_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `scgi_busy_buffers_size size;` По умолчанию: scgi_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `scgi_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `scgi_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `scgi_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `scgi_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `scgi_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `scgi_temp_file_write_size size;` По умолчанию: scgi_temp_file_write_size 8k|16k;. Контекст: http, server, location.

## ngx_http_ssi_module

Страница: https://nginx.org/en/docs/http/ngx_http_ssi_module.html

- `ssi_min_file_chunk` — снят: память и буферы — открытый код. Синтаксис: `ssi_min_file_chunk size;` По умолчанию: ssi_min_file_chunk 1k;. Контекст: http, server, location.

## ngx_http_ssl_module

Страница: https://nginx.org/en/docs/http/ngx_http_ssl_module.html

- `ssl_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `ssl_buffer_size size;` По умолчанию: ssl_buffer_size 16k;. Контекст: http, server.

## ngx_http_tunnel_module

Страница: https://nginx.org/en/docs/http/ngx_http_tunnel_module.html

- `tunnel_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `tunnel_buffer_size size;` По умолчанию: tunnel_buffer_size 16k;. Контекст: http, server, location.
- `tunnel_send_lowat` — снят: память и буферы — открытый код. Синтаксис: `tunnel_send_lowat size;` По умолчанию: tunnel_send_lowat 0;. Контекст: http, server, location.
- `tunnel_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `tunnel_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `tunnel_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `tunnel_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_uwsgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html

- `uwsgi_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_buffer_size size;` По умолчанию: uwsgi_buffer_size 4k|8k;. Контекст: http, server, location.
- `uwsgi_buffers` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_buffers number size;` По умолчанию: uwsgi_buffers 8 4k|8k;. Контекст: http, server, location.
- `uwsgi_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_busy_buffers_size size;` По умолчанию: uwsgi_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `uwsgi_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_temp_file_write_size size;` По умолчанию: uwsgi_temp_file_write_size 8k|16k;. Контекст: http, server, location.

## ngx_http_v2_module

Страница: https://nginx.org/en/docs/http/ngx_http_v2_module.html

- `http2_body_preread_size` — снят: память и буферы — открытый код. Синтаксис: `http2_body_preread_size size;` По умолчанию: http2_body_preread_size 64k;. Контекст: http, server.
- `http2_recv_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `http2_recv_buffer_size size;` По умолчанию: http2_recv_buffer_size 256k;. Контекст: http.

## ngx_http_v3_module

Страница: https://nginx.org/en/docs/http/ngx_http_v3_module.html

- `http3_stream_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `http3_stream_buffer_size size;` По умолчанию: http3_stream_buffer_size 64k;. Контекст: http, server.

## ngx_mail_imap_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_imap_module.html

- `imap_client_buffer` — снят: память и буферы — открытый код. Синтаксис: `imap_client_buffer size;` По умолчанию: imap_client_buffer 4k|8k;. Контекст: mail, server.

## ngx_mail_proxy_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_proxy_module.html

- `proxy_buffer` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffer size;` По умолчанию: proxy_buffer 4k|8k;. Контекст: mail, server.

## ngx_mail_smtp_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_smtp_module.html

- `smtp_client_buffer` — снят: память и буферы — открытый код. Синтаксис: `smtp_client_buffer size;` По умолчанию: smtp_client_buffer 4k|8k;. Контекст: mail, server.

## ngx_stream_core_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_core_module.html

- `preread_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `preread_buffer_size size;` По умолчанию: preread_buffer_size 16k;. Контекст: stream, server.
- `server_names_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_bucket_size size;` По умолчанию: server_names_hash_bucket_size 32|64|128;. Контекст: stream.
- `server_names_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_max_size size;` По умолчанию: server_names_hash_max_size 512;. Контекст: stream.
- `variables_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `variables_hash_bucket_size size;` По умолчанию: variables_hash_bucket_size 64;. Контекст: stream.
- `variables_hash_max_size` — снят: память и буферы — открытый код, в описании есть возможности Plus. Синтаксис: `variables_hash_max_size size;` По умолчанию: variables_hash_max_size 1024;. Контекст: stream.

## ngx_stream_log_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_log_module.html

- `open_log_file_cache` — снят: память и буферы — открытый код. Синтаксис: `open_log_file_cache max=N [inactive=time] [min_uses=N] [valid=time]; open_log_file_cache off;` По умолчанию: open_log_file_cache off;. Контекст: stream, server.

## ngx_stream_map_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_map_module.html

- `map_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_bucket_size size;` По умолчанию: map_hash_bucket_size 32|64|128;. Контекст: stream.
- `map_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_max_size size;` По умолчанию: map_hash_max_size 2048;. Контекст: stream.

## ngx_stream_mqtt_filter_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_mqtt_filter_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `mqtt_buffers` — снят: память и буферы — NGINX Plus. Синтаксис: `mqtt_buffers number size;` По умолчанию: mqtt_buffers 100 1k;. Контекст: stream, server.
- `mqtt_rewrite_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `mqtt_rewrite_buffer_size size;` По умолчанию: mqtt_rewrite_buffer_size 4k|8k;. Контекст: server.

## ngx_stream_proxy_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html

- `proxy_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffer_size size;` По умолчанию: proxy_buffer_size 16k;. Контекст: stream, server.
- `proxy_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_rcvbuf size;` По умолчанию: —. Контекст: stream, server.
- `proxy_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_sndbuf size;` По умолчанию: —. Контекст: stream, server.

## ngx_stream_zone_sync_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_zone_sync_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `zone_sync_buffers` — снят: память и буферы — NGINX Plus. Синтаксис: `zone_sync_buffers number size;` По умолчанию: zone_sync_buffers 8 4k|8k;. Контекст: stream, server.
- `zone_sync_recv_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `zone_sync_recv_buffer_size size;` По умолчанию: zone_sync_recv_buffer_size 4k|8k;. Контекст: stream, server.

# Снято: процесс и цикл событий

Выбор `epoll`/`kqueue`, `accept_mutex`, демон, pid, привязка к ядрам, лимиты процесса, gperftools. Ёмкость остаётся тремя директивами в `kept.md`: `worker_processes`, `worker_connections`, `worker_shutdown_timeout`.

## ngx_http_core_module

Страница: https://nginx.org/en/docs/http/ngx_http_core_module.html

- `tcp_nopush` — снят: процесс и цикл событий — открытый код. Синтаксис: `tcp_nopush on | off;` По умолчанию: tcp_nopush off;. Контекст: http, server, location.

## ngx_core_module

Страница: https://nginx.org/en/docs/ngx_core_module.html

- `accept_mutex` — снят: процесс и цикл событий — открытый код. Синтаксис: `accept_mutex on | off;` По умолчанию: accept_mutex off;. Контекст: events.
- `accept_mutex_delay` — снят: процесс и цикл событий — открытый код. Синтаксис: `accept_mutex_delay time;` По умолчанию: accept_mutex_delay 500ms;. Контекст: events.
- `daemon` — снят: процесс и цикл событий — открытый код. Синтаксис: `daemon on | off;` По умолчанию: daemon on;. Контекст: main.
- `debug_connection` — снят: процесс и цикл событий — открытый код. Синтаксис: `debug_connection address | CIDR | unix:;` По умолчанию: —. Контекст: events.
- `debug_points` — снят: процесс и цикл событий — открытый код. Синтаксис: `debug_points abort | stop;` По умолчанию: —. Контекст: main.
- `env` — снят: процесс и цикл событий — открытый код. Синтаксис: `env variable[=value];` По умолчанию: env TZ;. Контекст: main.
- `events` — снят: процесс и цикл событий — открытый код. Синтаксис: `events { ... }` По умолчанию: —. Контекст: main.
- `lock_file` — снят: процесс и цикл событий — открытый код. Синтаксис: `lock_file file;` По умолчанию: lock_file logs/nginx.lock;. Контекст: main.
- `master_process` — снят: процесс и цикл событий — открытый код. Синтаксис: `master_process on | off;` По умолчанию: master_process on;. Контекст: main.
- `multi_accept` — снят: процесс и цикл событий — открытый код. Синтаксис: `multi_accept on | off;` По умолчанию: multi_accept off;. Контекст: events.
- `pcre_jit` — снят: процесс и цикл событий — открытый код. Синтаксис: `pcre_jit on | off;` По умолчанию: pcre_jit off;. Контекст: main.
- `pid` — снят: процесс и цикл событий — открытый код. Синтаксис: `pid file;` По умолчанию: pid logs/nginx.pid;. Контекст: main.
- `ssl_object_cache_inheritable` — снят: процесс и цикл событий — открытый код. Синтаксис: `ssl_object_cache_inheritable on | off;` По умолчанию: ssl_object_cache_inheritable on;. Контекст: main.
- `thread_pool` — снят: процесс и цикл событий — открытый код. Синтаксис: `thread_pool name threads=number [max_queue=number];` По умолчанию: thread_pool default threads=32 max_queue=65536;. Контекст: main.
- `timer_resolution` — снят: процесс и цикл событий — открытый код. Синтаксис: `timer_resolution interval;` По умолчанию: —. Контекст: main.
- `use` — снят: процесс и цикл событий — открытый код. Синтаксис: `use method;` По умолчанию: —. Контекст: events.
- `worker_aio_requests` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_aio_requests number;` По умолчанию: worker_aio_requests 32;. Контекст: events.
- `worker_cpu_affinity` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_cpu_affinity cpumask ...; worker_cpu_affinity auto [cpumask];` По умолчанию: —. Контекст: main.
- `worker_priority` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_priority number;` По умолчанию: worker_priority 0;. Контекст: main.
- `worker_rlimit_core` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_rlimit_core size;` По умолчанию: —. Контекст: main.
- `worker_rlimit_nofile` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_rlimit_nofile number;` По умолчанию: —. Контекст: main.
- `working_directory` — снят: процесс и цикл событий — открытый код. Синтаксис: `working_directory directory;` По умолчанию: —. Контекст: main.

## ngx_google_perftools_module

Страница: https://nginx.org/en/docs/ngx_google_perftools_module.html

- `google_perftools_profiles` — снят: процесс и цикл событий — открытый код. Синтаксис: `google_perftools_profiles file;` По умолчанию: —. Контекст: main.

# Снято: чужой рантайм

Встраиваемый Perl, njs, динамические модули `.so`, команда прямо в OpenSSL, аппаратный engine OpenSSL, eBPF и GSO для QUIC. Скриптовые хуки на запросе этим не запрещены: запрещён перенос именно этих директив.

## ngx_http_db_module

Страница: https://nginx.org/en/docs/http/ngx_http_db_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `db_ssl_conf_command` — снят: чужой рантайм — NGINX Plus. Синтаксис: `db_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_grpc_module

Страница: https://nginx.org/en/docs/http/ngx_http_grpc_module.html

- `grpc_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `grpc_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_js_module

Страница: https://nginx.org/en/docs/http/ngx_http_js_module.html

- `js_access` — снят: чужой рантайм — открытый код. Синтаксис: `js_access module.function;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_body_filter` — снят: чужой рантайм — открытый код. Синтаксис: `js_body_filter module.function [buffer_type=string | buffer];` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_content` — снят: чужой рантайм — открытый код. Синтаксис: `js_content module.function;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_context_reuse` — снят: чужой рантайм — открытый код. Синтаксис: `js_context_reuse number;` По умолчанию: js_context_reuse 128;. Контекст: http, server, location.
- `js_engine` — снят: чужой рантайм — открытый код. Синтаксис: `js_engine njs | qjs;` По умолчанию: js_engine njs;. Контекст: http, server, location.
- `js_fetch_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_buffer_size size;` По умолчанию: js_fetch_buffer_size 16k;. Контекст: http, server, location.
- `js_fetch_ciphers` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_ciphers ciphers;` По умолчанию: js_fetch_ciphers HIGH:!aNULL:!MD5;. Контекст: http, server, location.
- `js_fetch_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_conf_command name value;` По умолчанию: —. Контекст: http, server, location.
- `js_fetch_keepalive` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive connections;` По умолчанию: js_fetch_keepalive 0;. Контекст: http, server, location.
- `js_fetch_keepalive_requests` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_requests number;` По умолчанию: js_fetch_keepalive_requests 1000;. Контекст: http, server, location.
- `js_fetch_keepalive_time` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_time time;` По умолчанию: js_fetch_keepalive_time 1h;. Контекст: http, server, location.
- `js_fetch_keepalive_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_timeout time;` По умолчанию: js_fetch_keepalive_timeout 60s;. Контекст: http, server, location.
- `js_fetch_max_response_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_max_response_buffer_size size;` По умолчанию: js_fetch_max_response_buffer_size 1m;. Контекст: http, server, location.
- `js_fetch_protocols` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_protocols [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: js_fetch_protocols TLSv1.2 TLSv1.3;. Контекст: http, server, location.
- `js_fetch_proxy` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_proxy url;` По умолчанию: —. Контекст: http, server, location.
- `js_fetch_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_timeout time;` По умолчанию: js_fetch_timeout 60s;. Контекст: http, server, location.
- `js_fetch_trusted_certificate` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_trusted_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `js_fetch_verify` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify on | off;` По умолчанию: js_fetch_verify on;. Контекст: http, server, location.
- `js_fetch_verify_depth` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify_depth number;` По умолчанию: js_fetch_verify_depth 100;. Контекст: http, server, location.
- `js_header_filter` — снят: чужой рантайм — открытый код. Синтаксис: `js_header_filter module.function;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_import` — снят: чужой рантайм — открытый код. Синтаксис: `js_import module.js | export_name from module.js;` По умолчанию: —. Контекст: http, server, location.
- `js_include` — снят: чужой рантайм — открытый код. Синтаксис: `js_include file;` По умолчанию: —. Контекст: http.
- `js_load_http_native_module` — снят: чужой рантайм — открытый код. Синтаксис: `js_load_http_native_module path [as name];` По умолчанию: —. Контекст: main.
- `js_path` — снят: чужой рантайм — открытый код. Синтаксис: `js_path path;` По умолчанию: —. Контекст: http, server, location.
- `js_periodic` — снят: чужой рантайм — открытый код. Синтаксис: `js_periodic module.function [interval=time] [jitter=number] [worker_affinity=mask];` По умолчанию: —. Контекст: location.
- `js_preload_object` — снят: чужой рантайм — открытый код. Синтаксис: `js_preload_object name.json | name from file.json;` По умолчанию: —. Контекст: http, server, location.
- `js_set` — снят: чужой рантайм — открытый код. Синтаксис: `js_set $variable module.function [nocache];` По умолчанию: —. Контекст: http, server, location.
- `js_shared_dict_zone` — снят: чужой рантайм — открытый код. Синтаксис: `js_shared_dict_zone zone=name:size [timeout=time] [type=string|number] [evict] [state=file];` По умолчанию: —. Контекст: http.
- `js_var` — снят: чужой рантайм — открытый код. Синтаксис: `js_var $variable [value];` По умолчанию: —. Контекст: http, server, location.

## ngx_http_perl_module

Страница: https://nginx.org/en/docs/http/ngx_http_perl_module.html

- `perl` — снят: чужой рантайм — открытый код. Синтаксис: `perl module::function|'sub { ... }';` По умолчанию: —. Контекст: location, limit_except.
- `perl_modules` — снят: чужой рантайм — открытый код. Синтаксис: `perl_modules path;` По умолчанию: —. Контекст: http.
- `perl_require` — снят: чужой рантайм — открытый код. Синтаксис: `perl_require module;` По умолчанию: —. Контекст: http.
- `perl_set` — снят: чужой рантайм — открытый код. Синтаксис: `perl_set $variable module::function|'sub { ... }';` По умолчанию: —. Контекст: http.

## ngx_http_proxy_module

Страница: https://nginx.org/en/docs/http/ngx_http_proxy_module.html

- `proxy_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `proxy_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_ssl_module

Страница: https://nginx.org/en/docs/http/ngx_http_ssl_module.html

- `ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_conf_command name value;` По умолчанию: —. Контекст: http, server.

## ngx_http_uwsgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html

- `uwsgi_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `uwsgi_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_v3_module

Страница: https://nginx.org/en/docs/http/ngx_http_v3_module.html

- `quic_bpf` — снят: чужой рантайм — открытый код. Синтаксис: `quic_bpf on | off;` По умолчанию: quic_bpf off;. Контекст: main.
- `quic_gso` — снят: чужой рантайм — открытый код. Синтаксис: `quic_gso on | off;` По умолчанию: quic_gso off;. Контекст: http, server.

## ngx_mail_ssl_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_ssl_module.html

- `ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_conf_command name value;` По умолчанию: —. Контекст: mail, server.

## ngx_core_module

Страница: https://nginx.org/en/docs/ngx_core_module.html

- `load_module` — снят: чужой рантайм — открытый код. Синтаксис: `load_module file;` По умолчанию: —. Контекст: main.
- `ssl_engine` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_engine device;` По умолчанию: —. Контекст: main.

## ngx_stream_js_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_js_module.html

- `js_access` — снят: чужой рантайм — открытый код. Синтаксис: `js_access module.function;` По умолчанию: —. Контекст: stream, server.
- `js_context_reuse` — снят: чужой рантайм — открытый код. Синтаксис: `js_context_reuse number;` По умолчанию: js_context_reuse 128;. Контекст: stream, server.
- `js_engine` — снят: чужой рантайм — открытый код. Синтаксис: `js_engine njs | qjs;` По умолчанию: js_engine njs;. Контекст: stream, server.
- `js_fetch_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_buffer_size size;` По умолчанию: js_fetch_buffer_size 16k;. Контекст: stream, server.
- `js_fetch_ciphers` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_ciphers ciphers;` По умолчанию: js_fetch_ciphers HIGH:!aNULL:!MD5;. Контекст: stream, server.
- `js_fetch_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_conf_command name value;` По умолчанию: —. Контекст: stream, server.
- `js_fetch_keepalive` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive connections;` По умолчанию: js_fetch_keepalive 0;. Контекст: stream, server.
- `js_fetch_keepalive_requests` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_requests number;` По умолчанию: js_fetch_keepalive_requests 1000;. Контекст: stream, server.
- `js_fetch_keepalive_time` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_time time;` По умолчанию: js_fetch_keepalive_time 1h;. Контекст: stream, server.
- `js_fetch_keepalive_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_timeout time;` По умолчанию: js_fetch_keepalive_timeout 60s;. Контекст: stream, server.
- `js_fetch_max_response_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_max_response_buffer_size size;` По умолчанию: js_fetch_max_response_buffer_size 1m;. Контекст: stream, server.
- `js_fetch_protocols` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_protocols [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: js_fetch_protocols TLSv1.2 TLSv1.3;. Контекст: stream, server.
- `js_fetch_proxy` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_proxy url;` По умолчанию: —. Контекст: stream, server.
- `js_fetch_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_timeout time;` По умолчанию: js_fetch_timeout 60s;. Контекст: stream, server.
- `js_fetch_trusted_certificate` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_trusted_certificate file;` По умолчанию: —. Контекст: stream, server.
- `js_fetch_verify` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify on | off;` По умолчанию: js_fetch_verify on;. Контекст: stream, server.
- `js_fetch_verify_depth` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify_depth number;` По умолчанию: js_fetch_verify_depth 100;. Контекст: stream, server.
- `js_filter` — снят: чужой рантайм — открытый код. Синтаксис: `js_filter module.function;` По умолчанию: —. Контекст: stream, server.
- `js_import` — снят: чужой рантайм — открытый код. Синтаксис: `js_import module.js | export_name from module.js;` По умолчанию: —. Контекст: stream, server.
- `js_include` — снят: чужой рантайм — открытый код. Синтаксис: `js_include file;` По умолчанию: —. Контекст: stream.
- `js_load_stream_native_module` — снят: чужой рантайм — открытый код. Синтаксис: `js_load_stream_native_module path [as name];` По умолчанию: —. Контекст: main.
- `js_path` — снят: чужой рантайм — открытый код. Синтаксис: `js_path path;` По умолчанию: —. Контекст: stream, server.
- `js_periodic` — снят: чужой рантайм — открытый код. Синтаксис: `js_periodic module.function [interval=time] [jitter=number] [worker_affinity=mask];` По умолчанию: —. Контекст: server.
- `js_preload_object` — снят: чужой рантайм — открытый код. Синтаксис: `js_preload_object name.json | name from file.json;` По умолчанию: —. Контекст: stream, server.
- `js_preread` — снят: чужой рантайм — открытый код. Синтаксис: `js_preread module.function;` По умолчанию: —. Контекст: stream, server.
- `js_set` — снят: чужой рантайм — открытый код. Синтаксис: `js_set $variable module.function [nocache];` По умолчанию: —. Контекст: stream, server.
- `js_shared_dict_zone` — снят: чужой рантайм — открытый код. Синтаксис: `js_shared_dict_zone zone=name:size [timeout=time] [type=string|number] [evict] [state=file];` По умолчанию: —. Контекст: stream.
- `js_var` — снят: чужой рантайм — открытый код. Синтаксис: `js_var $variable [value];` По умолчанию: —. Контекст: stream, server.

## ngx_stream_proxy_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html

- `proxy_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `proxy_ssl_conf_command name value;` По умолчанию: —. Контекст: stream, server.

## ngx_stream_ssl_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html

- `ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_conf_command name value;` По умолчанию: —. Контекст: stream, server.

## ngx_stream_zone_sync_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_zone_sync_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `zone_sync_ssl_conf_command` — снят: чужой рантайм — NGINX Plus. Синтаксис: `zone_sync_ssl_conf_command name value;` По умолчанию: —. Контекст: stream, server.
