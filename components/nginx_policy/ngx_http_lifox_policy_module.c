#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "../policy/lifox_policy.h"

typedef struct {
    ngx_str_t path;
    ngx_str_t token;
    ngx_str_t csrf;
} ngx_http_lifox_policy_conf_t;

static char *ngx_http_lifox_policy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static void *ngx_http_lifox_policy_create_conf(ngx_conf_t *cf);
static char *ngx_http_lifox_policy_merge_conf(ngx_conf_t *cf, void *parent, void *child);

static ngx_command_t ngx_http_lifox_policy_commands[] = {
    { ngx_string("lifox_policy"), NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS,
      ngx_http_lifox_policy, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    { ngx_string("lifox_policy_path"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_lifox_policy_conf_t, path), NULL },
    { ngx_string("lifox_policy_token"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_lifox_policy_conf_t, token), NULL },
    { ngx_string("lifox_policy_csrf"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_lifox_policy_conf_t, csrf), NULL },
    ngx_null_command
};

static ngx_http_module_t ngx_http_lifox_policy_ctx = {
    NULL, NULL, NULL, NULL, NULL, NULL,
    ngx_http_lifox_policy_create_conf,
    ngx_http_lifox_policy_merge_conf
};

ngx_module_t ngx_http_lifox_policy_module = {
    NGX_MODULE_V1,
    &ngx_http_lifox_policy_ctx,
    ngx_http_lifox_policy_commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

static const char lifox_policy_html_prefix[] =
"<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
"<title>Lifox 内核控制</title><style>"
":root{color-scheme:light;--blue:#0064e6;--ink:#172033;--muted:#526078;--line:#cbd3df;--paper:#fff;--ground:#f3f6fa}"
"*{box-sizing:border-box}body{margin:0;background:var(--ground);color:var(--ink);font:16px/1.6 -apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Microsoft YaHei\",sans-serif}"
"header{background:var(--paper);border-bottom:1px solid var(--line);padding:22px max(20px,calc((100vw - 1120px)/2))}"
"header strong{color:var(--blue);font-size:22px}header span{display:block;color:var(--muted);font-size:14px}"
"main{max-width:1120px;margin:0 auto;padding:32px 20px;display:grid;grid-template-columns:minmax(0,1fr) 280px;gap:36px;align-items:start}"
"h1{font-size:28px;line-height:1.25;margin:0 0 12px}p{margin:0 0 22px;color:var(--muted)}"
"form{background:var(--paper);border:1px solid var(--line);padding:26px;display:grid;gap:17px}"
"label{display:grid;gap:6px;font-weight:650}label small{font-weight:400;color:var(--muted)}"
"input,select{width:100%;min-height:44px;border:1px solid #8995a8;border-radius:3px;background:var(--paper);color:var(--ink);padding:8px 10px;font:inherit}"
"input:focus-visible,select:focus-visible,button:focus-visible{outline:3px solid #85b8ff;outline-offset:2px}"
"button{min-height:46px;border:0;border-radius:3px;background:var(--blue);color:var(--paper);font:650 16px/1.2 inherit;cursor:pointer;padding:12px 18px}"
"aside{border-top:3px solid var(--blue);padding-top:16px}aside h2{font-size:17px;margin:0 0 12px}aside ul{margin:0;padding-left:20px;color:var(--muted)}aside li+li{margin-top:10px}"
"@media(max-width:760px){main{grid-template-columns:1fr;padding:24px 14px;gap:26px}form{padding:18px}header{padding:18px 14px}h1{font-size:25px}}"
"</style></head><body><header><strong>LIFOX / LOCAL CONTROL</strong><span>仅监听回环地址 · Basic 认证 + 独立 CSRF 令牌 · 下次启动生效</span></header>"
"<main><section><h1>内核与设备启动策略</h1><p>只允许下列白名单字段。保存采用原子替换；运行 init 会写入并回读实际接口，失败则拒绝启动服务。</p>"
"<form method=\"post\" action=\"/\"><input type=\"hidden\" name=\"csrf_token\" value=\"";
static const char lifox_policy_html_suffix[] =
"\"><input type=\"hidden\" name=\"version\" value=\"2\">"
"<label>安全模式<select name=\"security_mode\" required><option value=\"baseline\">Baseline</option><option value=\"hardened\">Hardened</option></select></label>"
"<label>CPU 锁频（kHz）<input name=\"cpu_lock_khz\" value=\"0\" inputmode=\"numeric\" pattern=\"0|[1-9][0-9]{5,7}\" required><small>0 不锁定；其余为 100000 至 10000000。</small></label>"
"<label>Swap 加密要求<select name=\"swap_encryption\"><option value=\"off\">Off</option><option value=\"require\">Require</option></select></label>"
"<label>镜像压缩<select name=\"compression\"><option value=\"xz\">XZ / LZMA2</option></select></label>"
"<label>内核指针可见性<select name=\"kptr_restrict\"><option value=\"1\">1 — 限制</option><option value=\"2\">2 — 完全隐藏</option></select></label>"
"<label>IPv4 转发<select name=\"ip_forward\"><option value=\"0\">0 — 禁用</option><option value=\"1\">1 — 启用（仅路由用途）</option></select></label>"
"<label>透明大页<select name=\"thp_mode\"><option value=\"madvise\">MADVISE</option><option value=\"always\">Always</option><option value=\"never\">Never</option></select><small>4KiB 基础页由架构固定，不能在线改成其他页面大小。</small></label>"
"<label>2MiB 大页数量<input type=\"number\" name=\"hugepages_2m\" value=\"0\" min=\"0\" max=\"1024\" required></label>"
"<label>1GiB 大页数量<input type=\"number\" name=\"hugepages_1g\" value=\"0\" min=\"0\" max=\"4\" required><small>无对应硬件／内核接口时仅接受 0。</small></label>"
"<label>nginx AppArmor<select name=\"apparmor_nginx\"><option value=\"enforce\">Enforce</option><option value=\"complain\">Complain</option><option value=\"disabled\">Disabled</option></select></label>"
"<label>USB 新设备授权<select name=\"usb_new_devices\"><option value=\"enabled\">Enabled</option><option value=\"disabled\">Disabled</option></select></label>"
"<label>8250 串口<select name=\"serial_ports\"><option value=\"enabled\">Enabled</option><option value=\"disabled\">Disabled</option></select><small>活动串口控制台共享驱动时拒绝禁用，防止失联。</small></label>"
"<label>非根盘 SATA / AHCI<select name=\"sata_non_root\"><option value=\"enabled\">Enabled</option><option value=\"disabled\">Disabled</option></select><small>根块设备所在控制器始终保留。</small></label>"
"<button type=\"submit\">校验并原子保存 v2 策略</button></form></section>"
"<aside><h2>安全边界</h2><ul><li>正文最大 4096 字节</li><li>14 个策略字段各出现一次</li><li>独立 CSRF 令牌仅存活于本次启动</li><li>策略文件固定 0600</li><li>无任意命令、路径或 sysctl 输入</li><li>无 TLS 时不开放外部监听</li></ul></aside>"
"</main></body></html>";

static ngx_int_t add_header(ngx_http_request_t *r, const char *name, const char *value)
{
    ngx_table_elt_t *header = ngx_list_push(&r->headers_out.headers);
    if (!header)
        return NGX_ERROR;
    header->hash = 1;
    header->key.data = (u_char *)name;
    header->key.len = ngx_strlen(name);
    header->value.data = (u_char *)value;
    header->value.len = ngx_strlen(value);
    return NGX_OK;
}

static void security_headers(ngx_http_request_t *r)
{
    add_header(r, "Cache-Control", "no-store");
    add_header(r, "X-Content-Type-Options", "nosniff");
    add_header(r, "X-Frame-Options", "DENY");
    add_header(r, "Referrer-Policy", "no-referrer");
    add_header(r, "Content-Security-Policy",
               "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
}

static ngx_int_t reply(ngx_http_request_t *r, ngx_uint_t status, const char *type,
                       const char *body)
{
    ngx_buf_t *buffer;
    ngx_chain_t chain;

    r->headers_out.status = status;
    r->headers_out.content_type.data = (u_char *)type;
    r->headers_out.content_type.len = ngx_strlen(type);
    r->headers_out.content_type_len = r->headers_out.content_type.len;
    r->headers_out.content_length_n = (off_t)ngx_strlen(body);
    security_headers(r);
    if (r->method == NGX_HTTP_HEAD)
        return ngx_http_send_header(r);
    buffer = ngx_calloc_buf(r->pool);
    if (!buffer)
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    buffer->pos = (u_char *)body;
    buffer->last = buffer->pos + ngx_strlen(body);
    buffer->memory = 1;
    buffer->last_buf = 1;
    buffer->last_in_chain = 1;
    chain.buf = buffer;
    chain.next = NULL;
    if (ngx_http_send_header(r) != NGX_OK)
        return NGX_ERROR;
    return ngx_http_output_filter(r, &chain);
}

static ngx_int_t unauthorized(ngx_http_request_t *r)
{
    if (add_header(r, "WWW-Authenticate", "Basic realm=\"Lifox\", charset=\"UTF-8\"") != NGX_OK)
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    return reply(r, NGX_HTTP_UNAUTHORIZED, "text/plain; charset=utf-8", "authentication required\n");
}

static size_t base64_encode(const unsigned char *input, size_t length, char *output)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, used = 0;

    for (i = 0; i < length; i += 3) {
        unsigned int value = (unsigned int)input[i] << 16;
        size_t remaining = length - i;
        if (remaining > 1)
            value |= (unsigned int)input[i + 1] << 8;
        if (remaining > 2)
            value |= input[i + 2];
        output[used++] = alphabet[(value >> 18) & 63];
        output[used++] = alphabet[(value >> 12) & 63];
        output[used++] = remaining > 1 ? alphabet[(value >> 6) & 63] : '=';
        output[used++] = remaining > 2 ? alphabet[value & 63] : '=';
    }
    output[used] = '\0';
    return used;
}

static ngx_int_t authenticated(ngx_http_request_t *r, ngx_http_lifox_policy_conf_t *conf)
{
    unsigned char identity[6 + 64];
    char encoded[4 * ((sizeof(identity) + 2) / 3) + 1];
    ngx_str_t *header;
    size_t length;
    unsigned char difference;
    size_t i;

    if (conf->token.len != 64)
        return 0;
    memcpy(identity, "lifox:", 6);
    memcpy(identity + 6, conf->token.data, 64);
    length = base64_encode(identity, sizeof(identity), encoded);
    ngx_explicit_memzero(identity, sizeof(identity));
    header = r->headers_in.authorization ? &r->headers_in.authorization->value : NULL;
    if (!header || header->len != length + 6 || ngx_strncasecmp(header->data, (u_char *)"Basic ", 6) != 0)
        return 0;
    difference = 0;
    for (i = 0; i < length; ++i)
        difference |= (unsigned char)(header->data[i + 6] ^ (u_char)encoded[i]);
    ngx_explicit_memzero(encoded, sizeof(encoded));
    return difference == 0;
}

static ngx_http_lifox_policy_conf_t *request_conf(ngx_http_request_t *r)
{
    return ngx_http_get_module_loc_conf(r, ngx_http_lifox_policy_module);
}

static void policy_body(ngx_http_request_t *r)
{
    ngx_http_lifox_policy_conf_t *conf = request_conf(r);
    struct lifox_policy policy;
    ngx_chain_t *chain;
    char error[128];
    char *body;
    size_t length = 0, offset = 0;

    if (!authenticated(r, conf)) {
        unauthorized(r);
        return;
    }
    if (!r->request_body || r->request_body->temp_file) {
        reply(r, NGX_HTTP_BAD_REQUEST, "text/plain; charset=utf-8", "in-memory body required\n");
        return;
    }
    for (chain = r->request_body->bufs; chain; chain = chain->next) {
        size_t size = ngx_buf_size(chain->buf);
        if (size > LIFOX_POLICY_MAX_BODY - length) {
            reply(r, NGX_HTTP_REQUEST_ENTITY_TOO_LARGE, "text/plain; charset=utf-8", "body too large\n");
            return;
        }
        length += size;
    }
    if (length == 0 || length != (size_t)r->headers_in.content_length_n) {
        reply(r, NGX_HTTP_BAD_REQUEST, "text/plain; charset=utf-8", "invalid body length\n");
        return;
    }
    body = ngx_palloc(r->pool, length);
    if (!body) {
        reply(r, NGX_HTTP_INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", "allocation failed\n");
        return;
    }
    for (chain = r->request_body->bufs; chain; chain = chain->next) {
        size_t size = ngx_buf_size(chain->buf);
        ngx_memcpy(body + offset, chain->buf->pos, size);
        offset += size;
    }
    {
        static const char prefix[] = "csrf_token=";
        size_t prefix_length = sizeof(prefix) - 1;
        size_t required = prefix_length + 64 + 1;
        size_t i;
        unsigned char difference = 0;

        if (conf->csrf.len != 64 || length <= required ||
            ngx_strncmp(body, prefix, prefix_length) != 0 ||
            body[prefix_length + 64] != '&') {
            reply(r, NGX_HTTP_FORBIDDEN, "text/plain; charset=utf-8", "CSRF validation failed\n");
            return;
        }
        for (i = 0; i < 64; ++i)
            difference |= (unsigned char)(body[prefix_length + i] ^ conf->csrf.data[i]);
        if (difference != 0) {
            reply(r, NGX_HTTP_FORBIDDEN, "text/plain; charset=utf-8", "CSRF validation failed\n");
            return;
        }
        body += required;
        length -= required;
    }
    if (lifox_policy_parse(body, length, &policy, error, sizeof(error)) < 0) {
        ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                      "lifox policy rejected: %s", error);
        reply(r, 422, "text/plain; charset=utf-8", "policy validation failed\n");
        return;
    }
    if (!conf->path.len || lifox_policy_save((const char *)conf->path.data, &policy,
                                             error, sizeof(error)) < 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "lifox policy save failed: %s", error);
        reply(r, NGX_HTTP_INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", "policy not saved\n");
        return;
    }
    reply(r, NGX_HTTP_OK, "text/plain; charset=utf-8", "policy stored; reboot to apply\n");
}

static ngx_int_t policy_page(ngx_http_request_t *r, ngx_http_lifox_policy_conf_t *conf)
{
    size_t prefix = sizeof(lifox_policy_html_prefix) - 1;
    size_t suffix = sizeof(lifox_policy_html_suffix) - 1;
    size_t i;
    u_char *page, *position;

    if (conf->csrf.len != 64)
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    for (i = 0; i < conf->csrf.len; ++i) {
        if (!((conf->csrf.data[i] >= '0' && conf->csrf.data[i] <= '9') ||
              (conf->csrf.data[i] >= 'a' && conf->csrf.data[i] <= 'f')))
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    page = ngx_pnalloc(r->pool, prefix + conf->csrf.len + suffix + 1);
    if (!page)
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    position = ngx_copy(page, lifox_policy_html_prefix, prefix);
    position = ngx_copy(position, conf->csrf.data, conf->csrf.len);
    position = ngx_copy(position, lifox_policy_html_suffix, suffix);
    *position = '\0';
    return reply(r, NGX_HTTP_OK, "text/html; charset=utf-8", (const char *)page);
}

static ngx_int_t handler(ngx_http_request_t *r)
{
    ngx_http_lifox_policy_conf_t *conf = request_conf(r);
    ngx_int_t rc;

    if (!authenticated(r, conf))
        return unauthorized(r);
    if (r->method == NGX_HTTP_GET || r->method == NGX_HTTP_HEAD)
        return policy_page(r, conf);
    if (r->method != NGX_HTTP_POST) {
        add_header(r, "Allow", "GET, HEAD, POST");
        return reply(r, NGX_HTTP_NOT_ALLOWED, "text/plain; charset=utf-8", "method not allowed\n");
    }
    if (r->headers_in.content_length &&
        r->headers_in.content_length_n > (off_t)LIFOX_POLICY_MAX_BODY)
        return reply(r, NGX_HTTP_REQUEST_ENTITY_TOO_LARGE, "text/plain; charset=utf-8", "body too large\n");
    if (!r->headers_in.content_type ||
        r->headers_in.content_type->value.len != sizeof("application/x-www-form-urlencoded") - 1 ||
        ngx_strncmp(r->headers_in.content_type->value.data, "application/x-www-form-urlencoded",
                    sizeof("application/x-www-form-urlencoded") - 1) != 0 ||
        !r->headers_in.content_length || r->headers_in.content_length_n <= 0)
        return reply(r, NGX_HTTP_BAD_REQUEST, "text/plain; charset=utf-8", "strict form body required\n");
    rc = ngx_http_read_client_request_body(r, policy_body);
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE)
        return rc;
    return NGX_DONE;
}

static void *ngx_http_lifox_policy_create_conf(ngx_conf_t *cf)
{
    ngx_http_lifox_policy_conf_t *conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    return conf;
}

static char *ngx_http_lifox_policy_merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_lifox_policy_conf_t *previous = parent;
    ngx_http_lifox_policy_conf_t *conf = child;
    ngx_conf_merge_str_value(conf->path, previous->path, "/etc/lifox/policy.conf");
    ngx_conf_merge_str_value(conf->token, previous->token, "");
    ngx_conf_merge_str_value(conf->csrf, previous->csrf, "");
    return NGX_CONF_OK;
}

static char *ngx_http_lifox_policy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t *core = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    core->handler = handler;
    return NGX_CONF_OK;
}
