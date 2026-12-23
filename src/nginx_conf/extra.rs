use super::*;

#[derive(Clone)]
pub(super) struct ExtraDraft {
    pub(super) autoindex: Option<bool>,
    pub(super) exact_size: Option<bool>,
    pub(super) localtime: Option<bool>,
    pub(super) format: Option<IndexFormat>,
    pub(super) autoindex_local: bool,
    pub(super) exact_size_local: bool,
    pub(super) localtime_local: bool,
    pub(super) format_local: bool,
    pub(super) random_index: Option<bool>,
    pub(super) stub_status: bool,
    pub(super) empty_gif: bool,
    pub(super) browser: crate::extra::BrowserDraft,
    pub(super) browser_inherited: crate::extra::Browser,
    pub(super) referers: Option<Referers>,
    pub(super) referers_local: bool,
    pub(super) secure: Option<String>,
    pub(super) secure_link: Option<vars::Template>,
    pub(super) secure_link_md5: Option<vars::Template>,
    pub(super) secure_secret_local: bool,
    pub(super) secure_link_local: bool,
    pub(super) secure_link_md5_local: bool,
    pub(super) userid_mode: Option<UseridMode>,
    pub(super) userid_name: Option<String>,
    pub(super) userid_path: Option<String>,
    pub(super) userid_domain: Option<Option<String>>,
    pub(super) userid_expires: Option<UseridExpiry>,
    pub(super) userid_service: Option<u64>,
    pub(super) userid_flags: Option<crate::extra::UseridFlags>,
    pub(super) userid_mark: Option<Option<char>>,
    pub(super) userid_p3p: Option<Option<String>>,
    pub(super) dav: Option<DavMethods>,
    pub(super) dav_access: Option<crate::extra::DavAccess>,
    pub(super) dav_access_local: bool,
    pub(super) create_parents: Option<bool>,
    pub(super) min_delete_depth: Option<u32>,
    pub(super) flv: bool,
    pub(super) mp4: bool,
    pub(super) mp4_key_frame: Option<bool>,
    pub(super) mp4_limit_rate: Option<u64>,
    pub(super) mp4_limit_rate_after: Option<u64>,
    pub(super) mp4_buffer_size: Option<u64>,
    pub(super) mp4_max_buffer_size: Option<u64>,
    pub(super) image: Option<ImageFilter>,
    pub(super) image_sharpen: Option<u32>,
    pub(super) image_sharpen_local: bool,
    pub(super) image_interlace: Option<bool>,
    pub(super) image_interlace_local: bool,
    pub(super) image_transparency: Option<bool>,
    pub(super) image_transparency_local: bool,
    pub(super) jpeg_quality: Option<u8>,
    pub(super) jpeg_quality_local: bool,
    pub(super) webp_quality: Option<u8>,
    pub(super) webp_quality_local: bool,
    pub(super) xslt: Vec<PathBuf>,
    pub(super) xslt_local: bool,
    pub(super) xslt_params: Vec<XsltParam>,
    pub(super) xslt_types: Option<Vec<String>>,
    pub(super) xslt_last_modified: Option<bool>,
    pub(super) xslt_last_modified_local: bool,
    pub(super) xml_entities: Option<String>,
    pub(super) xml_entities_local: bool,
    pub(super) geo_country: Option<MarkedPath>,
    pub(super) geo_city: Option<MarkedPath>,
    pub(super) geo_org: Option<MarkedPath>,
    pub(super) geo_proxy: Vec<crate::access::Net>,
    pub(super) geo_proxy_recursive: Option<bool>,
    pub(super) geo_proxy_recursive_local: bool,
    /// Эффективные http/server/location OTel-значения (наследуются клоном).
    pub(super) otel: OtelLevel,
    pub(super) otel_trace_local: bool,
    pub(super) otel_context_local: bool,
    pub(super) otel_name_local: bool,
    pub(super) otel_attrs_local: bool,
    /// Http-уровень.
    pub(super) otel_service: Option<String>,
    pub(super) otel_resource: Vec<(String, String)>,
    pub(super) otel_exporter: Option<OtelExporter>,
    pub(super) otel_present: bool,
}

#[derive(Clone)]
pub(super) struct MarkedPath {
    pub(super) path: PathBuf,
    pub(super) file: String,
    pub(super) line: usize,
}

pub(super) fn fresh_extra() -> ExtraDraft {
    ExtraDraft {
        autoindex: None,
        exact_size: None,
        localtime: None,
        format: None,
        autoindex_local: false,
        exact_size_local: false,
        localtime_local: false,
        format_local: false,
        random_index: None,
        stub_status: false,
        empty_gif: false,
        browser: crate::extra::BrowserDraft::default(),
        browser_inherited: crate::extra::Browser::default(),
        referers: None,
        referers_local: false,
        secure: None,
        secure_link: None,
        secure_link_md5: None,
        secure_secret_local: false,
        secure_link_local: false,
        secure_link_md5_local: false,
        userid_mode: None,
        userid_name: None,
        userid_path: None,
        userid_domain: None,
        userid_expires: None,
        userid_service: None,
        userid_flags: None,
        userid_mark: None,
        userid_p3p: None,
        dav: None,
        dav_access: None,
        dav_access_local: false,
        create_parents: None,
        min_delete_depth: None,
        flv: false,
        mp4: false,
        mp4_key_frame: None,
        mp4_limit_rate: None,
        mp4_limit_rate_after: None,
        mp4_buffer_size: None,
        mp4_max_buffer_size: None,
        image: None,
        image_sharpen: None,
        image_sharpen_local: false,
        image_interlace: None,
        image_interlace_local: false,
        image_transparency: None,
        image_transparency_local: false,
        jpeg_quality: None,
        jpeg_quality_local: false,
        webp_quality: None,
        webp_quality_local: false,
        xslt: Vec::new(),
        xslt_local: false,
        xslt_params: Vec::new(),
        xslt_types: None,
        xslt_last_modified: None,
        xslt_last_modified_local: false,
        xml_entities: None,
        xml_entities_local: false,
        geo_country: None,
        geo_city: None,
        geo_org: None,
        geo_proxy: Vec::new(),
        geo_proxy_recursive: None,
        geo_proxy_recursive_local: false,
        otel: OtelLevel::default(),
        otel_trace_local: false,
        otel_context_local: false,
        otel_name_local: false,
        otel_attrs_local: false,
        otel_service: None,
        otel_resource: Vec::new(),
        otel_exporter: None,
        otel_present: false,
    }
}

pub(super) fn child_extra(parent: &ExtraDraft) -> ExtraDraft {
    let mut child = parent.clone();
    child.browser_inherited = parent.browser.resolve(&parent.browser_inherited);
    child.browser = crate::extra::BrowserDraft::default();
    child.referers_local = false;
    child.autoindex_local = false;
    child.exact_size_local = false;
    child.localtime_local = false;
    child.format_local = false;
    child.secure_secret_local = false;
    child.secure_link_local = false;
    child.secure_link_md5_local = false;
    child.dav_access_local = false;
    child.image_sharpen_local = false;
    child.image_interlace_local = false;
    child.image_transparency_local = false;
    child.jpeg_quality_local = false;
    child.webp_quality_local = false;
    child.geo_proxy_recursive_local = false;
    child.xslt_local = false;
    child.xslt_last_modified_local = false;
    child.xml_entities_local = false;
    child.otel_trace_local = false;
    child.otel_context_local = false;
    child.otel_name_local = false;
    child.otel_attrs_local = false;
    child
}

pub(super) fn finish_extra(draft: &ExtraDraft) -> Extra {
    let secure_link = if draft.secure.is_some() {
        None
    } else {
        match (&draft.secure_link, &draft.secure_link_md5) {
            (Some(expires), Some(md5)) => Some(crate::extra::SecureLink {
                expires: expires.clone(),
                md5: md5.clone(),
            }),
            _ => None,
        }
    };
    let image_sharpen = draft.image_sharpen.unwrap_or(0);
    let image_options = crate::extra::ImageOptions {
        sharpen: image_sharpen,
    };
    Extra {
        autoindex: draft.autoindex.unwrap_or(false),
        exact_size: draft.exact_size.unwrap_or(true),
        localtime: draft.localtime.unwrap_or(false),
        format: draft.format.unwrap_or(IndexFormat::Html),
        random_index: draft.random_index.unwrap_or(false),
        stub_status: draft.stub_status,
        empty_gif: draft.empty_gif,
        browser: draft.browser.resolve(&draft.browser_inherited),
        referers: draft.referers.clone(),
        secure: draft.secure.clone(),
        secure_link,
        userid: Userid {
            mode: draft.userid_mode.unwrap_or(UseridMode::Off),
            name: draft
                .userid_name
                .clone()
                .unwrap_or_else(|| "uid".to_string()),
            path: draft.userid_path.clone().unwrap_or_else(|| "/".to_string()),
            domain: draft.userid_domain.clone().unwrap_or(None),
            expires: draft.userid_expires.unwrap_or(UseridExpiry::Off),
            service: draft.userid_service,
            flags: draft.userid_flags.unwrap_or_default(),
            mark: draft.userid_mark.unwrap_or(None),
            p3p: draft.userid_p3p.clone().unwrap_or(None),
        },
        dav: draft.dav.unwrap_or_default(),
        dav_access: draft.dav_access.unwrap_or_default(),
        create_parents: draft.create_parents.unwrap_or(false),
        min_delete_depth: draft.min_delete_depth.unwrap_or(0),
        flv: draft.flv,
        mp4: draft.mp4,
        mp4_key_frame: draft.mp4_key_frame.unwrap_or(false),
        mp4_limit_rate: draft.mp4_limit_rate.unwrap_or(0),
        mp4_limit_rate_after: draft.mp4_limit_rate_after.unwrap_or(1024 * 1024),
        mp4_buffer_size: draft.mp4_buffer_size.unwrap_or(512 * 1024),
        mp4_max_buffer_size: draft.mp4_max_buffer_size.unwrap_or(10 * 1024 * 1024),
        image: draft
            .image
            .unwrap_or(ImageFilter::Off)
            .with_options(image_options),
        image_sharpen,
        jpeg_quality: draft.jpeg_quality.unwrap_or(75),
        webp_quality: draft.webp_quality.unwrap_or(80),
        image_interlace: draft.image_interlace.unwrap_or(false),
        image_transparency: draft.image_transparency.unwrap_or(true),
        xslt: draft.xslt.clone(),
        xslt_params: draft.xslt_params.clone(),
        xslt_types: draft
            .xslt_types
            .clone()
            .unwrap_or_else(|| vec!["text/xml".to_string()]),
        xslt_last_modified: draft.xslt_last_modified.unwrap_or(false),
        xml_entities: draft.xml_entities.clone(),
        trace: draft.otel.clone(),
    }
}

pub(super) fn is_extra_directive(name: &str) -> bool {
    matches!(
        name,
        "autoindex"
            | "autoindex_exact_size"
            | "autoindex_localtime"
            | "autoindex_format"
            | "random_index"
            | "stub_status"
            | "empty_gif"
            | "modern_browser"
            | "ancient_browser"
            | "modern_browser_value"
            | "ancient_browser_value"
            | "valid_referers"
            | "secure_link_secret"
            | "secure_link"
            | "secure_link_md5"
            | "userid"
            | "userid_name"
            | "userid_path"
            | "userid_domain"
            | "userid_expires"
            | "userid_service"
            | "userid_flags"
            | "userid_mark"
            | "userid_p3p"
            | "dav_methods"
            | "dav_access"
            | "create_full_put_path"
            | "min_delete_depth"
            | "flv"
            | "mp4"
            | "mp4_start_key_frame"
            | "mp4_limit_rate"
            | "mp4_limit_rate_after"
            | "mp4_buffer_size"
            | "mp4_max_buffer_size"
            | "image_filter"
            | "image_filter_jpeg_quality"
            | "image_filter_interlace"
            | "image_filter_sharpen"
            | "image_filter_transparency"
            | "image_filter_webp_quality"
            | "xslt_stylesheet"
            | "xslt_param"
            | "xslt_string_param"
            | "xslt_types"
            | "xslt_last_modified"
            | "xml_external_entities"
            | "xml_entities"
            | "geoip_country"
            | "geoip_city"
            | "geoip_org"
            | "geoip_proxy"
            | "geoip_proxy_recursive"
            | "otel_trace"
            | "otel_trace_context"
            | "otel_service_name"
            | "otel_span_name"
            | "otel_span_attr"
            | "otel_resource_attr"
            | "otel_exporter"
    )
}

pub(super) fn apply_extra(
    name: &str,
    args: &[String],
    placed: &Placed,
    at: ExtraAt,
    base: &Path,
    known: &HashSet<String>,
    draft: &mut ExtraDraft,
) -> Result<(), ConfigError> {
    let at_http = matches!(at, ExtraAt::Http);
    let in_location = matches!(at, ExtraAt::Location);
    if !in_location
        && matches!(
            name,
            "random_index"
                | "stub_status"
                | "empty_gif"
                | "secure_link_secret"
                | "flv"
                | "mp4"
                | "image_filter"
        )
    {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    }
    if at_http && name == "valid_referers" {
        return Err(placed.invalid("директива valid_referers не в этом блоке"));
    }
    if !at_http && http_only_extra(name) {
        if extra_unready(name) {
            return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
        }
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    }
    match name {
        "autoindex" => {
            if draft.autoindex_local {
                return Err(placed.invalid("autoindex повторяется"));
            }
            draft.autoindex = Some(on_off(args, placed, name)?);
            draft.autoindex_local = true;
        }
        "autoindex_exact_size" => {
            if draft.exact_size_local {
                return Err(placed.invalid("autoindex_exact_size повторяется"));
            }
            draft.exact_size = Some(on_off(args, placed, name)?);
            draft.exact_size_local = true;
        }
        "autoindex_localtime" => {
            if draft.localtime_local {
                return Err(placed.invalid("autoindex_localtime повторяется"));
            }
            draft.localtime = Some(on_off(args, placed, name)?);
            draft.localtime_local = true;
        }
        "autoindex_format" => {
            if draft.format_local {
                return Err(placed.invalid("autoindex_format повторяется"));
            }
            draft.format = Some(parse_index_format(args, placed)?);
            draft.format_local = true;
        }
        "random_index" => draft.random_index = Some(on_off(args, placed, name)?),
        "stub_status" => {
            if !args.is_empty() {
                return Err(placed.invalid("stub_status"));
            }
            draft.stub_status = true;
        }
        "empty_gif" => {
            if !args.is_empty() {
                return Err(placed.invalid("empty_gif"));
            }
            draft.empty_gif = true;
        }
        "modern_browser" => {
            draft.browser.modern_set = true;
            match args {
                [one] if one == "unlisted" => {
                    draft.browser.modern_unlisted = true;
                }
                [browser, version] => {
                    let browser = crate::extra::BrowserName::parse(browser).ok_or_else(|| {
                        placed.invalid(format!("modern_browser: неизвестный браузер {browser}"))
                    })?;
                    let version = crate::extra::parse_version_arg(version).ok_or_else(|| {
                        placed.invalid(format!("modern_browser: версия {version}"))
                    })?;
                    draft
                        .browser
                        .modern
                        .push(crate::extra::ModernBrowser { browser, version });
                }
                _ => return Err(placed.invalid("modern_browser: браузер и версия или unlisted")),
            }
        }
        "ancient_browser" => {
            if args.is_empty() {
                return Err(placed.invalid("ancient_browser"));
            }
            draft.browser.ancient_set = true;
            for arg in args {
                if arg == "netscape4" {
                    draft.browser.netscape4 = true;
                } else {
                    draft.browser.ancient.push(arg.clone());
                }
            }
        }
        "modern_browser_value" => {
            draft.browser.modern_value = Some(one_string(args, placed)?);
        }
        "ancient_browser_value" => {
            draft.browser.ancient_value = Some(one_string(args, placed)?);
        }
        "valid_referers" => {
            if !draft.referers_local {
                draft.referers = Some(Referers::default());
                draft.referers_local = true;
            }
            let Some(rules) = draft.referers.as_mut() else {
                return Err(placed.invalid("valid_referers"));
            };
            parse_referers(args, placed, rules)?;
        }
        "secure_link_secret" => {
            if draft.secure_secret_local {
                return Err(placed.invalid("secure_link_secret повторяется"));
            }
            if draft.secure_link_local || draft.secure_link_md5_local {
                return Err(
                    placed.invalid("secure_link_secret вместе с secure_link/secure_link_md5")
                );
            }
            let secret = one_string(args, placed)?;
            reject_var_path(&secret, placed, name)?;
            if secret.is_empty() || secret.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(placed.invalid("secure_link_secret"));
            }
            draft.secure = Some(secret);
            draft.secure_secret_local = true;
            // В nginx секрет в этом контексте вытесняет унаследованную
            // современную пару, но не смешивается с ней на одном уровне.
            draft.secure_link = None;
            draft.secure_link_md5 = None;
        }
        "secure_link" => {
            if draft.secure_link_local {
                return Err(placed.invalid("secure_link повторяется"));
            }
            if draft.secure_secret_local {
                return Err(placed.invalid("secure_link вместе с secure_link_secret"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("secure_link: одно выражение")),
            };
            if text.is_empty() {
                return Err(placed.invalid("secure_link: пустое выражение"));
            }
            let template = vars::parse_template(&text, false, known)
                .map_err(|err| placed.invalid(format!("secure_link: {err}")))?;
            draft.secure_link = Some(template);
            draft.secure_link_local = true;
            // Современная пара перекрывает унаследованный secure_link_secret.
            draft.secure = None;
        }
        "secure_link_md5" => {
            if draft.secure_link_md5_local {
                return Err(placed.invalid("secure_link_md5 повторяется"));
            }
            if draft.secure_secret_local {
                return Err(placed.invalid("secure_link_md5 вместе с secure_link_secret"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("secure_link_md5: одно выражение")),
            };
            if text.is_empty() {
                return Err(placed.invalid("secure_link_md5: пустое выражение"));
            }
            let template = vars::parse_template(&text, false, known)
                .map_err(|err| placed.invalid(format!("secure_link_md5: {err}")))?;
            draft.secure_link_md5 = Some(template);
            draft.secure_link_md5_local = true;
            draft.secure = None;
        }
        "userid" => draft.userid_mode = Some(parse_userid_mode(args, placed)?),
        "userid_name" => draft.userid_name = Some(userid_name_token(args, placed, name)?),
        "userid_path" => draft.userid_path = Some(cookie_path(args, placed)?),
        "userid_domain" => draft.userid_domain = Some(cookie_domain(args, placed)?),
        "userid_expires" => draft.userid_expires = Some(parse_userid_expires(args, placed)?),
        "userid_service" => {
            let text = one_string(args, placed)?;
            let value: u64 = text
                .parse()
                .map_err(|_| placed.invalid(format!("не число ({text})")))?;
            draft.userid_service = Some(value);
        }
        "userid_flags" => {
            draft.userid_flags = Some(parse_userid_flags(args, placed)?);
        }
        "userid_mark" => {
            let text = one_string(args, placed)?;
            draft.userid_mark = Some(parse_userid_mark(&text, placed)?);
        }
        "userid_p3p" => {
            let text = one_string(args, placed)?;
            if text.bytes().any(|byte| byte == b'\r' || byte == b'\n') {
                return Err(placed.invalid("userid_p3p"));
            }
            draft.userid_p3p = Some(if text == "none" { None } else { Some(text) });
        }
        "dav_methods" => draft.dav = Some(parse_dav_methods(args, placed)?),
        "dav_access" => {
            if draft.dav_access_local {
                return Err(placed.invalid("dav_access повторяется"));
            }
            draft.dav_access = Some(
                crate::extra::DavAccess::parse(args).map_err(|()| placed.invalid("dav_access"))?,
            );
            draft.dav_access_local = true;
        }
        "create_full_put_path" => draft.create_parents = Some(on_off(args, placed, name)?),
        "min_delete_depth" => draft.min_delete_depth = Some(one_u32(args, placed)?),
        "flv" => {
            if !args.is_empty() {
                return Err(placed.invalid("flv"));
            }
            draft.flv = true;
        }
        "mp4" => {
            if !args.is_empty() {
                return Err(placed.invalid("mp4"));
            }
            draft.mp4 = true;
        }
        "mp4_start_key_frame" => draft.mp4_key_frame = Some(on_off(args, placed, name)?),
        "mp4_limit_rate" => {
            draft.mp4_limit_rate = Some(one_size(args, placed)?);
        }
        "mp4_limit_rate_after" => {
            draft.mp4_limit_rate_after = Some(one_size(args, placed)?);
        }
        "mp4_buffer_size" => {
            draft.mp4_buffer_size = Some(one_size(args, placed)?);
        }
        "mp4_max_buffer_size" => {
            draft.mp4_max_buffer_size = Some(one_size(args, placed)?);
        }
        "image_filter" => draft.image = Some(parse_image_filter(args, placed)?),
        "image_filter_jpeg_quality" => {
            if draft.jpeg_quality_local {
                return Err(placed.invalid("image_filter_jpeg_quality повторяется"));
            }
            let quality = one_u32(args, placed)?;
            if !(1..=100).contains(&quality) {
                return Err(placed.invalid("image_filter_jpeg_quality"));
            }
            draft.jpeg_quality = Some(u8::try_from(quality).map_err(|_| placed.invalid(name))?);
            draft.jpeg_quality_local = true;
        }
        "image_filter_interlace" => {
            if draft.image_interlace_local {
                return Err(placed.invalid("image_filter_interlace повторяется"));
            }
            draft.image_interlace = Some(on_off(args, placed, name)?);
            draft.image_interlace_local = true;
        }
        "image_filter_sharpen" => {
            if draft.image_sharpen_local {
                return Err(placed.invalid("image_filter_sharpen повторяется"));
            }
            let text = match args {
                [text] => text,
                _ => return Err(placed.invalid("image_filter_sharpen: нужен один аргумент")),
            };
            let sharp = parse_image_sharpen(text).map_err(|()| {
                placed.invalid(format!(
                    "image_filter_sharpen: процент 0..=4294967295 ({text})"
                ))
            })?;
            draft.image_sharpen = Some(sharp);
            draft.image_sharpen_local = true;
        }
        "image_filter_transparency" => {
            if draft.image_transparency_local {
                return Err(placed.invalid("image_filter_transparency повторяется"));
            }
            draft.image_transparency = Some(on_off(args, placed, name)?);
            draft.image_transparency_local = true;
        }
        "image_filter_webp_quality" => {
            if draft.webp_quality_local {
                return Err(placed.invalid("image_filter_webp_quality повторяется"));
            }
            let text = one_string(args, placed)?;
            let quality = parse_u32(&text).map_err(|_| {
                placed.invalid(format!("image_filter_webp_quality: не число ({text})"))
            })?;
            if !(1..=100).contains(&quality) {
                return Err(placed.invalid("image_filter_webp_quality"));
            }
            draft.webp_quality = Some(u8::try_from(quality).map_err(|_| placed.invalid(name))?);
            draft.webp_quality_local = true;
        }
        "xslt_stylesheet" => {
            let path = stylesheet_file(base, &one_string(args, placed)?, placed)?;
            if !draft.xslt_local {
                draft.xslt.clear();
                draft.xslt_local = true;
            }
            draft.xslt.push(path);
        }
        "xslt_param" | "xslt_string_param" => {
            let (param_name, value) = parse_xslt_param(args, placed, known)?;
            if let Some(slot) = draft
                .xslt_params
                .iter_mut()
                .find(|item| item.name == param_name)
            {
                slot.value = value;
            } else {
                draft.xslt_params.push(XsltParam {
                    name: param_name,
                    value,
                });
            }
        }
        "xslt_types" => draft.xslt_types = Some(parse_xslt_types(args, placed)?),
        "xslt_last_modified" => {
            if draft.xslt_last_modified_local {
                return Err(placed.invalid("xslt_last_modified повторяется"));
            }
            draft.xslt_last_modified = Some(on_off(args, placed, name)?);
            draft.xslt_last_modified_local = true;
        }
        "xml_external_entities" => {
            let value = one_string(args, placed)?;
            if value == "on" {
                return Err(placed.invalid("xml_external_entities on не принимается"));
            }
            if value != "off" {
                return Err(placed.invalid("xml_external_entities: on или off"));
            }
        }
        "xml_entities" => {
            if draft.xml_entities_local {
                return Err(placed.invalid("xml_entities повторяется"));
            }
            let path = one_string(args, placed)?;
            draft.xml_entities = Some(xml_entities_file(base, &path, placed)?);
            draft.xml_entities_local = true;
        }
        "geoip_country" => {
            draft.geo_country = Some(mmdb_path(
                base,
                args,
                placed,
                name,
                draft.geo_country.is_some(),
            )?);
        }
        "geoip_city" => {
            draft.geo_city = Some(mmdb_path(
                base,
                args,
                placed,
                name,
                draft.geo_city.is_some(),
            )?);
        }
        "geoip_org" => {
            draft.geo_org = Some(mmdb_path(
                base,
                args,
                placed,
                name,
                draft.geo_org.is_some(),
            )?);
        }
        "geoip_proxy" => {
            let text = one_string(args, placed)?;
            let net = crate::access::parse_net(&text)
                .map_err(|_| placed.invalid("geoip_proxy: адрес"))?;
            draft.geo_proxy.push(net);
        }
        "geoip_proxy_recursive" => {
            if draft.geo_proxy_recursive_local {
                return Err(placed.invalid("geoip_proxy_recursive повторяется"));
            }
            draft.geo_proxy_recursive = Some(on_off(args, placed, name)?);
            draft.geo_proxy_recursive_local = true;
        }
        "otel_trace" => {
            if draft.otel_trace_local {
                return Err(placed.invalid("otel_trace повторяется"));
            }
            let text = one_string(args, placed)?;
            let template =
                vars::parse_template(&text, false, known).map_err(|err| placed.invalid(err))?;
            draft.otel.trace = Some(template);
            draft.otel.present = true;
            draft.otel_trace_local = true;
            draft.otel_present = true;
        }
        "otel_trace_context" => {
            if draft.otel_context_local {
                return Err(placed.invalid("otel_trace_context повторяется"));
            }
            let text = one_string(args, placed)?;
            let mode = TraceContextMode::parse(&text).ok_or_else(|| {
                placed.invalid("otel_trace_context: ignore, extract, inject или propagate")
            })?;
            draft.otel.context = mode;
            draft.otel.present = true;
            draft.otel_context_local = true;
            draft.otel_present = true;
        }
        "otel_service_name" => {
            if draft.otel_service.is_some() {
                return Err(placed.invalid("otel_service_name повторяется"));
            }
            draft.otel_service = Some(otel_literal(args, placed, name)?);
            draft.otel_present = true;
        }
        "otel_span_name" => {
            if draft.otel_name_local {
                return Err(placed.invalid("otel_span_name повторяется"));
            }
            let text = one_string(args, placed)?;
            draft.otel.span_name = Some(otel_template(&text, placed, known)?);
            draft.otel.present = true;
            draft.otel_name_local = true;
            draft.otel_present = true;
        }
        "otel_span_attr" => {
            if !draft.otel_attrs_local {
                draft.otel.span_attrs.clear();
                draft.otel_attrs_local = true;
            }
            if draft.otel.span_attrs.len() >= crate::otel::config::MAX_SPAN_ATTRS {
                return Err(placed.invalid("otel_span_attr: больше 64 директив"));
            }
            push_otel_attr(
                &mut draft.otel.span_attrs,
                args,
                placed,
                known,
                "otel_span_attr",
            )?;
            draft.otel.present = true;
            draft.otel_present = true;
        }
        "otel_resource_attr" => {
            let (attr_name, value) = otel_literals(args, placed, name)?;
            if draft.otel_resource.len() >= crate::otel::config::MAX_RESOURCE_ATTRS
                && !draft
                    .otel_resource
                    .iter()
                    .any(|(name, _)| name == &attr_name)
            {
                return Err(placed.invalid("otel_resource_attr: больше 64 атрибутов"));
            }
            if let Some(slot) = draft
                .otel_resource
                .iter_mut()
                .find(|(existing, _)| existing == &attr_name)
            {
                slot.1 = value;
            } else {
                draft.otel_resource.push((attr_name, value));
            }
            draft.otel_present = true;
        }
        "otel_exporter" => {
            return Err(placed.invalid("otel_exporter: блок"));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

pub(super) enum ExtraAt {
    Http,
    Server,
    Location,
}

pub(super) fn http_only_extra(name: &str) -> bool {
    matches!(
        name,
        "geoip_country"
            | "geoip_city"
            | "geoip_org"
            | "geoip_proxy"
            | "geoip_proxy_recursive"
            | "otel_service_name"
            | "otel_resource_attr"
            | "otel_exporter"
    )
}

pub(super) fn extra_unready(_name: &str) -> bool {
    false
}

pub(super) fn mmdb_path(
    base: &Path,
    args: &[String],
    placed: &Placed,
    name: &str,
    already: bool,
) -> Result<MarkedPath, ConfigError> {
    if already {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    let text = one_string(args, placed)?;
    if text.is_empty()
        || text.contains('$')
        || text.contains("://")
        || text
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(placed.invalid(format!("{name}: путь")));
    }
    let raw = Path::new(&text);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if !joined.is_file() {
        return Err(placed.invalid(format!("{name}: нет файла")));
    }
    Ok(MarkedPath {
        path: joined,
        file: placed.file.clone(),
        line: placed.line,
    })
}

pub(super) fn otel_literal(
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<String, ConfigError> {
    let text = one_string(args, placed)?;
    if text.is_empty()
        || text.contains('$')
        || text
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
        || text.len() > 128
    {
        return Err(placed.invalid(name));
    }
    Ok(text)
}

pub(super) fn otel_template(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::vars::Template, ConfigError> {
    if secret_var(text) {
        return Err(placed.invalid("otel_span_name/otel_span_attr: запрещённая переменная"));
    }
    vars::parse_template(text, false, known).map_err(|err| placed.invalid(err))
}

/// Запрещённые источники секретов/сырого query для `otel_span_name` и
/// `otel_span_attr` (политика секретов TRACE-001).
pub(super) fn otel_forbidden_var(name: &str) -> bool {
    matches!(
        name,
        "http_authorization"
            | "http_proxy_authorization"
            | "http_cookie"
            | "sent_http_set_cookie"
            | "args"
            | "query_string"
            | "request_uri"
            | "is_args"
    ) || name.starts_with("arg_")
}

pub(super) fn secret_var(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'$' {
            index += 1;
            continue;
        }
        index += 1;
        let name = if bytes.get(index) == Some(&b'{') {
            index += 1;
            let start = index;
            while index < bytes.len() && bytes[index] != b'}' {
                index += 1;
            }
            let name = &text[start..index];
            if index < bytes.len() {
                index += 1;
            }
            name
        } else {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            &text[start..index]
        };
        if otel_forbidden_var(name) {
            return true;
        }
    }
    false
}

pub(super) fn push_otel_attr(
    slot: &mut Vec<OtelSpanAttr>,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    directive: &str,
) -> Result<(), ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid(directive));
    };
    if !otel_attr_name(name) {
        return Err(placed.invalid(directive));
    }
    let template = otel_template(value, placed, known)?;
    // Повторы имени допустимы и сохраняют порядок.
    slot.push(OtelSpanAttr {
        name: name.clone(),
        value: template,
    });
    Ok(())
}

pub(super) fn otel_attr_name(name: &str) -> bool {
    crate::otel::config::valid_attr_name(name)
}

/// `otel_resource_attr name value`: оба аргумента — литералы; переменные не
/// раскрываются. Имя и значение проверяются статически.
pub(super) fn otel_literals(
    args: &[String],
    placed: &Placed,
    directive: &str,
) -> Result<(String, String), ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid(directive));
    };
    if !otel_attr_name(name)
        || value.len() > crate::otel::config::MAX_ATTR_VALUE
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
        || value.to_ascii_lowercase().contains("authorization:")
        || value.to_ascii_lowercase().contains("cookie:")
        || value.to_ascii_lowercase().contains("bearer ")
    {
        return Err(placed.invalid(directive));
    }
    Ok((name.clone(), value.clone()))
}

pub(super) fn parse_otel_exporter(
    body: &[Stmt],
    base: &Path,
    placed: &Placed,
) -> Result<OtelExporter, ConfigError> {
    let mut endpoint = None;
    let mut ca = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;
    let mut interval = crate::otel::config::DEFAULT_INTERVAL;
    let mut batch_size = crate::otel::config::DEFAULT_BATCH_SIZE;
    let mut batch_count = crate::otel::config::DEFAULT_BATCH_COUNT;
    let mut interval_set = false;
    let mut batch_size_set = false;
    let mut batch_count_set = false;
    for stmt in body {
        let at = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(at.invalid("otel_exporter: неизвестный блок"));
        };
        match name.as_str() {
            "endpoint" => {
                if endpoint.is_some() {
                    return Err(at.invalid("otel_exporter: endpoint повторяется"));
                }
                endpoint = Some(parse_otel_endpoint(&one_string(args, &at)?, &at)?);
            }
            "trusted_certificate" => {
                if ca.is_some() {
                    return Err(at.invalid("otel_exporter: trusted_certificate повторяется"));
                }
                let text = one_string(args, &at)?;
                if text.is_empty() || text.contains('$') {
                    return Err(at.invalid("otel_exporter: trusted_certificate"));
                }
                let raw = Path::new(&text);
                let path = if raw.is_absolute() {
                    raw.to_path_buf()
                } else {
                    base.join(raw)
                };
                ca = Some(
                    crate::otel::config::load_trusted_certificate(&path)
                        .map_err(|err| at.invalid(format!("otel_exporter: {err}")))?,
                );
            }
            "header" => {
                let [raw_name, value] = args.as_slice() else {
                    return Err(at.invalid("otel_exporter: header name value"));
                };
                if headers.len() >= crate::otel::config::MAX_HEADERS {
                    return Err(at.invalid("otel_exporter: больше 16 header"));
                }
                let name = raw_name.to_ascii_lowercase();
                if !crate::otel::config::valid_grpc_header_name(&name)
                    || !crate::otel::config::valid_grpc_header_value(value)
                {
                    return Err(at.invalid("otel_exporter: header"));
                }
                header_bytes = header_bytes.saturating_add(value.len());
                if header_bytes > crate::otel::config::MAX_HEADERS_BYTES {
                    return Err(at.invalid("otel_exporter: header больше 8192 байт"));
                }
                headers.push((name, value.clone()));
            }
            "interval" => {
                if interval_set {
                    return Err(at.invalid("otel_exporter: interval повторяется"));
                }
                let text = one_string(args, &at)?;
                let value = parse_otel_duration(&text)
                    .ok_or_else(|| at.invalid("otel_exporter: interval 10ms..3600s"))?;
                if !(crate::otel::config::MIN_INTERVAL..=crate::otel::config::MAX_INTERVAL)
                    .contains(&value)
                {
                    return Err(at.invalid("otel_exporter: interval 10ms..3600s"));
                }
                interval = value;
                interval_set = true;
            }
            "batch_size" => {
                if batch_size_set {
                    return Err(at.invalid("otel_exporter: batch_size повторяется"));
                }
                let text = one_string(args, &at)?;
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(at.invalid("otel_exporter: batch_size 1..2048"));
                }
                let value: usize = text
                    .parse()
                    .map_err(|_| at.invalid("otel_exporter: batch_size 1..2048"))?;
                if !(1..=crate::otel::config::MAX_BATCH_SIZE).contains(&value) {
                    return Err(at.invalid("otel_exporter: batch_size 1..2048"));
                }
                batch_size = value;
                batch_size_set = true;
            }
            "batch_count" => {
                if batch_count_set {
                    return Err(at.invalid("otel_exporter: batch_count повторяется"));
                }
                let text = one_string(args, &at)?;
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(at.invalid("otel_exporter: batch_count 1..16"));
                }
                let value: usize = text
                    .parse()
                    .map_err(|_| at.invalid("otel_exporter: batch_count 1..16"))?;
                if !(1..=crate::otel::config::MAX_BATCH_COUNT).contains(&value) {
                    return Err(at.invalid("otel_exporter: batch_count 1..16"));
                }
                batch_count = value;
                batch_count_set = true;
            }
            other => return Err(at.invalid(format!("otel_exporter: неизвестный ключ {other}"))),
        }
    }
    let endpoint = endpoint.ok_or_else(|| placed.invalid("otel_exporter: нужен endpoint"))?;
    Ok(OtelExporter {
        endpoint,
        ca,
        headers,
        interval,
        batch_size,
        batch_count,
    })
}

pub(super) fn parse_otel_endpoint(
    text: &str,
    placed: &Placed,
) -> Result<crate::trace::TraceEndpoint, ConfigError> {
    let bad = || placed.invalid("otel_exporter: адрес");
    if text.is_empty() || text.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(bad());
    }
    let (https, rest) = if let Some(rest) = text.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix("http://") {
        (false, rest)
    } else {
        (false, text)
    };
    if rest.is_empty()
        || rest.contains(['@', '/', '?', '#'])
        || rest.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(bad());
    }
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (host, tail) = inner.split_once(']').ok_or_else(bad)?;
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        let Some(raw) = tail.strip_prefix(':') else {
            return Err(bad());
        };
        (host.to_string(), parse_port(raw).ok_or_else(bad)?)
    } else {
        let Some((host, raw)) = rest.rsplit_once(':') else {
            return Err(bad());
        };
        if host.is_empty() || host.contains(':') || host.contains(['[', ']']) || raw.is_empty() {
            return Err(bad());
        }
        (host.to_string(), parse_port(raw).ok_or_else(bad)?)
    };
    if host.is_empty() || host.len() > 255 {
        return Err(bad());
    }
    Ok(crate::trace::TraceEndpoint {
        https,
        host,
        port,
        // Для OTLP/gRPC путь фиксирован в trace::transport; endpoint.path
        // транспортным helper'ом не используется.
        path: String::new(),
    })
}

/// nginx-время для `otel_exporter { interval ...; }`: один или несколько
/// компонентов (`10ms`, `5s`, `1h30m`); без единицы — секунды.
pub(super) fn parse_otel_duration(text: &str) -> Option<Duration> {
    if text.is_empty() || !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut millis: u128 = 0;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if start == index {
            return None;
        }
        let number: u128 = text[start..index].parse().ok()?;
        let factor: u128 = if text[index..].starts_with("ms") {
            index += 2;
            1
        } else if index < bytes.len() {
            let unit = bytes[index];
            index += 1;
            match unit {
                b's' => 1_000,
                b'm' => 60_000,
                b'h' => 3_600_000,
                b'd' => 86_400_000,
                b'w' => 604_800_000,
                b'M' => 2_592_000_000,
                b'y' => 31_536_000_000,
                _ => return None,
            }
        } else {
            // Как в nginx: число без суффикса — секунды.
            1_000
        };
        millis = millis.checked_add(number.checked_mul(factor)?)?;
        if millis > u128::from(u64::MAX) {
            return None;
        }
    }
    let millis = u64::try_from(millis).ok()?;
    Some(Duration::from_millis(millis))
}

pub(super) fn parse_port(text: &str) -> Option<u16> {
    let port: u16 = text.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

pub(super) fn parse_image_filter(
    args: &[String],
    placed: &Placed,
) -> Result<ImageFilter, ConfigError> {
    match args {
        [mode] if mode == "off" => Ok(ImageFilter::Off),
        [mode] if mode == "test" => Ok(ImageFilter::Test),
        [mode] if mode == "size" => Ok(ImageFilter::Size),
        [mode, degrees] if mode == "rotate" => match degrees.as_str() {
            "90" => Ok(ImageFilter::Rotate(90)),
            "180" => Ok(ImageFilter::Rotate(180)),
            "270" => Ok(ImageFilter::Rotate(270)),
            _ => Err(placed.invalid("image_filter")),
        },
        [mode, width, height] if mode == "resize" || mode == "crop" => {
            let width = side_px(width, placed)?;
            let height = side_px(height, placed)?;
            if mode == "resize" {
                Ok(ImageFilter::Resize { width, height })
            } else {
                Ok(ImageFilter::Crop { width, height })
            }
        }
        _ => Err(placed.invalid("image_filter")),
    }
}

/// `image_filter_sharpen percent`: как в nginx — неотрицательное целое без
/// верхней границы 1000 (документация nginx допускает > 100). Ограничение
/// только по ширине счётчика; знак и мусор отвергаются.
pub(super) fn parse_image_sharpen(text: &str) -> Result<u32, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse::<u32>().map_err(|_| ())
}

pub(super) fn side_px(text: &str, placed: &Placed) -> Result<u32, ConfigError> {
    let value = parse_u32(text).map_err(|_| placed.invalid("image_filter"))?;
    if (1..=4096).contains(&value) {
        Ok(value)
    } else {
        Err(placed.invalid("image_filter"))
    }
}

pub(super) fn stylesheet_file(
    base: &Path,
    text: &str,
    placed: &Placed,
) -> Result<PathBuf, ConfigError> {
    let bad = || placed.invalid("xslt_stylesheet: путь");
    if text.is_empty()
        || text.bytes().any(|byte| byte == 0)
        || text.contains('$')
        || text.contains("://")
    {
        return Err(bad());
    }
    let raw = Path::new(text);
    if raw
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if joined
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let root = std::fs::canonicalize(base).map_err(|_| bad())?;
    let canon = std::fs::canonicalize(&joined).map_err(|_| bad())?;
    if !canon.is_file() || !canon.starts_with(&root) {
        return Err(bad());
    }
    Ok(canon)
}

pub(super) const XML_ENTITIES_CAP: u64 = 1024 * 1024;

pub(super) fn xml_entities_file(
    base: &Path,
    text: &str,
    placed: &Placed,
) -> Result<String, ConfigError> {
    let bad = || placed.invalid("xml_entities: путь");
    if text.is_empty()
        || text.bytes().any(|byte| byte == 0)
        || text.contains('$')
        || text.contains("://")
    {
        return Err(bad());
    }
    let raw = Path::new(text);
    if raw
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if joined
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let root = std::fs::canonicalize(base).map_err(|_| bad())?;
    let canon = std::fs::canonicalize(&joined).map_err(|_| bad())?;
    if !canon.is_file() || !canon.starts_with(&root) {
        return Err(bad());
    }
    let meta = std::fs::metadata(&canon).map_err(|_| bad())?;
    if meta.len() > XML_ENTITIES_CAP {
        return Err(placed.invalid("xml_entities: файл больше 1 МиБ"));
    }
    let bytes =
        std::fs::read(&canon).map_err(|_| placed.invalid("xml_entities: файл не читается"))?;
    if bytes.len() as u64 > XML_ENTITIES_CAP {
        return Err(placed.invalid("xml_entities: файл больше 1 МиБ"));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| placed.invalid("xml_entities: нужен UTF-8 DTD"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if !crate::extra::xml_entities_valid(text) {
        return Err(
            placed.invalid("xml_entities: только внутренние ENTITY-объявления без SYSTEM/PUBLIC")
        );
    }
    Ok(text.to_string())
}

pub(super) fn parse_xslt_param(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(String, crate::vars::Template), ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid("xslt_param"));
    };
    let ok = {
        let mut chars = name.chars();
        match chars.next() {
            Some(first) if first.is_ascii_alphabetic() || first == '_' => {
                chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.')
                    && name.len() <= 64
            }
            _ => false,
        }
    };
    if !ok {
        return Err(placed.invalid("xslt_param"));
    }
    let value = vars::parse_template(value, false, known).map_err(|err| placed.invalid(err))?;
    Ok((name.clone(), value))
}

pub(super) fn parse_xslt_types(
    args: &[String],
    placed: &Placed,
) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("xslt_types пуст"));
    }
    let mut out = Vec::new();
    for arg in args {
        let base = arg
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.is_empty()
            || !base.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+')
            })
        {
            return Err(placed.invalid("xslt_types"));
        }
        if !out.iter().any(|item| item == &base) {
            out.push(base);
        }
    }
    Ok(out)
}

pub(super) fn parse_index_format(
    args: &[String],
    placed: &Placed,
) -> Result<IndexFormat, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "html" => Ok(IndexFormat::Html),
        "json" => Ok(IndexFormat::Json),
        "xml" => Ok(IndexFormat::Xml),
        "jsonp" => Ok(IndexFormat::Jsonp),
        _ => Err(placed.invalid("autoindex_format: html, json, jsonp или xml")),
    }
}

pub(super) fn parse_referers(
    args: &[String],
    placed: &Placed,
    rules: &mut Referers,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("valid_referers пуст"));
    }
    for arg in args {
        if arg.is_empty() {
            return Err(placed.invalid("valid_referers: пустой referer"));
        }
        match arg.as_str() {
            "none" => rules.none = true,
            "blocked" => rules.blocked = true,
            "server_names" => rules.server_names = true,
            _ => {
                if let Some(pattern) = arg.strip_prefix('~') {
                    if pattern.is_empty() {
                        return Err(placed.invalid("valid_referers: пустой regex"));
                    }
                    let compiled = regex::bytes::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .size_limit(1 << 20)
                        .dfa_size_limit(1 << 20)
                        .build()
                        .map_err(|err| {
                            placed.invalid(format!("valid_referers: regex не разобран ({err})"))
                        })?;
                    rules.regex.push(crate::extra::RefererRegex {
                        pattern: pattern.to_string(),
                        compiled,
                    });
                    continue;
                }
                let (host_part, path) = match arg.find('/') {
                    Some(at) => (&arg[..at], Some(arg[at..].to_string())),
                    None => (arg.as_str(), None),
                };
                let pattern = host_part.to_ascii_lowercase();
                validate_referer_pattern(&pattern, placed)?;
                if rules
                    .hosts
                    .iter()
                    .any(|item| referer_patterns_conflict(&item.pattern, &pattern))
                {
                    return Err(placed.invalid(format!(
                        "valid_referers: conflicting parameter \"{host_part}\""
                    )));
                }
                rules
                    .hosts
                    .push(crate::extra::RefererHost { pattern, path });
            }
        }
    }
    Ok(())
}

pub(super) fn validate_referer_pattern(pattern: &str, placed: &Placed) -> Result<(), ConfigError> {
    if pattern.is_empty() || pattern.contains('\0') || pattern.contains("..") {
        return Err(placed.invalid("valid_referers: хост"));
    }
    let stars = pattern.bytes().filter(|byte| *byte == b'*').count();
    if stars > 1 {
        return Err(placed.invalid("valid_referers: хост"));
    }
    if stars == 1 {
        let leading_dot = pattern.len() > 1 && pattern.starts_with('.');
        let leading_star = pattern.len() > 2 && pattern.starts_with("*.");
        let trailing_star = pattern.len() > 2 && pattern.ends_with(".*");
        if !(leading_dot || leading_star || trailing_star) {
            return Err(placed.invalid("valid_referers: хост"));
        }
    }
    Ok(())
}

pub(super) fn referer_pattern_side(pattern: &str) -> u8 {
    if pattern.len() > 1 && (pattern.starts_with("*.") || pattern.starts_with('.')) {
        1
    } else if pattern.ends_with(".*") {
        2
    } else {
        0
    }
}

pub(super) fn referer_head_key(pattern: &str) -> &str {
    pattern
        .strip_prefix("*.")
        .or_else(|| pattern.strip_prefix('.'))
        .unwrap_or(pattern)
}

pub(super) fn referer_patterns_conflict(one: &str, two: &str) -> bool {
    let one_side = referer_pattern_side(one);
    let two_side = referer_pattern_side(two);
    if one_side == 0 && two_side == 0 {
        return one == two;
    }
    if one_side == 1 && two_side == 1 {
        return referer_head_key(one) == referer_head_key(two);
    }
    if one_side == 2 && two_side == 2 {
        return one.strip_suffix(".*") == two.strip_suffix(".*");
    }
    // Ведущая точка ".example.com" конфликтует с точным example.com (skip=1);
    // "*.example.com" с точным example.com не конфликтует.
    if (one_side == 0 && two_side == 1) || (one_side == 1 && two_side == 0) {
        let (exact, head) = if one_side == 0 {
            (one, two)
        } else {
            (two, one)
        };
        return head.len() > 1 && head.starts_with('.') && &head[1..] == exact;
    }
    false
}

pub(super) fn validate_referers(rules: &Referers) -> Result<(), ConfigError> {
    if (rules.none || rules.blocked) && !rules.server_names && rules.hosts.is_empty() {
        return Err(ConfigError::Invalid(
            "the \"none\" or \"blocked\" referers are specified in the \"valid_referers\" directive without any valid referer".into(),
        ));
    }
    Ok(())
}

/// При финализации server подставить его имена в `server_names` и проверить
/// требование nginx: none/blocked должны сопровождаться хотя бы одним хостом.
pub(super) fn seal_referer_server_names(
    extra: &mut Extra,
    names: &[String],
) -> Result<(), ConfigError> {
    if let Some(rules) = extra.referers.as_mut() {
        if rules.server_names {
            rules.server_names_values = if names.is_empty() {
                vec![String::new()]
            } else {
                names.to_vec()
            };
        }
        validate_referers(rules)?;
    }
    Ok(())
}

pub(super) fn check_referer_host(host: &str, placed: &Placed) -> Result<(), ConfigError> {
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    if ok {
        Ok(())
    } else {
        Err(placed.invalid("valid_referers: хост"))
    }
}

pub(super) fn parse_dav_methods(
    args: &[String],
    placed: &Placed,
) -> Result<DavMethods, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("dav_methods"));
    }
    if args.iter().any(|arg| arg == "off") {
        if args.len() != 1 {
            return Err(placed.invalid("dav_methods"));
        }
        return Ok(DavMethods::default());
    }
    let mut methods = DavMethods::default();
    for arg in args {
        match arg.as_str() {
            "PUT" => methods.put = true,
            "DELETE" => methods.delete = true,
            "MKCOL" => methods.mkcol = true,
            "COPY" => methods.copy = true,
            "MOVE" => methods.relocate = true,
            "PROPFIND" => methods.propfind = true,
            _ => return Err(placed.invalid("dav_methods")),
        }
    }
    Ok(methods)
}

pub(super) fn parse_userid_mode(
    args: &[String],
    placed: &Placed,
) -> Result<UseridMode, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "on" => Ok(UseridMode::On),
        "off" => Ok(UseridMode::Off),
        "log" => Ok(UseridMode::Log),
        "v1" => Err(placed.invalid("userid: есть в nginx, у нас пока нет")),
        _ => Err(placed.invalid("userid: on, off или log")),
    }
}

pub(super) fn parse_userid_flags(
    args: &[String],
    placed: &Placed,
) -> Result<crate::extra::UseridFlags, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("userid_flags"));
    }
    if args.len() == 1 && args[0] == "off" {
        return Ok(crate::extra::UseridFlags {
            specified: true,
            httponly: false,
            secure: false,
        });
    }
    let mut flags = crate::extra::UseridFlags {
        specified: true,
        httponly: false,
        secure: false,
    };
    for flag in args {
        match flag.as_str() {
            "httponly" => {
                if flags.httponly {
                    return Err(placed.invalid("userid_flags: httponly повторяется"));
                }
                flags.httponly = true;
            }
            "secure" => {
                if flags.secure {
                    return Err(placed.invalid("userid_flags: secure повторяется"));
                }
                flags.secure = true;
            }
            "off" => {
                return Err(placed.invalid("userid_flags: off не сочетается с другими флагами"))
            }
            other => {
                return Err(
                    placed.invalid(format!("userid_flags: параметр {other} не принимается"))
                );
            }
        }
    }
    Ok(flags)
}

fn parse_userid_mark(text: &str, placed: &Placed) -> Result<Option<char>, ConfigError> {
    if text == "off" {
        return Ok(None);
    }
    let mut chars = text.chars();
    let Some(mark) = chars.next() else {
        return Err(placed.invalid("userid_mark"));
    };
    if chars.next().is_some() {
        return Err(placed.invalid("userid_mark"));
    }
    if mark.is_ascii_alphanumeric() || mark == '=' {
        Ok(Some(mark))
    } else {
        Err(placed.invalid("userid_mark"))
    }
}

pub(super) fn userid_name_token(
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<String, ConfigError> {
    let value = one_string(args, placed)?;
    let ok = (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if ok {
        Ok(value)
    } else {
        Err(placed.invalid(name))
    }
}

pub(super) fn cookie_path(args: &[String], placed: &Placed) -> Result<String, ConfigError> {
    let value = one_string(args, placed)?;
    let ok = value.starts_with('/')
        && value.len() <= 128
        && value.is_ascii()
        && !value
            .bytes()
            .any(|byte| matches!(byte, b';' | b' ' | b',' | 0));
    if ok {
        Ok(value)
    } else {
        Err(placed.invalid("userid_path"))
    }
}

pub(super) fn cookie_domain(
    args: &[String],
    placed: &Placed,
) -> Result<Option<String>, ConfigError> {
    let value = one_string(args, placed)?;
    if value == "none" || value == "off" {
        return Ok(None);
    }
    check_referer_host(&value, placed).map_err(|_| placed.invalid("userid_domain"))?;
    Ok(Some(value))
}

pub(super) fn parse_userid_expires(
    args: &[String],
    placed: &Placed,
) -> Result<UseridExpiry, ConfigError> {
    let text = one_string(args, placed)?;
    match text.as_str() {
        "off" => Ok(UseridExpiry::Off),
        "max" => Ok(UseridExpiry::Max),
        _ => {
            let value =
                parse_time(&text).map_err(|_| placed.invalid(format!("не время ({text})")))?;
            let value = check_duration("userid_expires", value).map_err(|err| placed.wrap(err))?;
            Ok(UseridExpiry::Seconds(value.as_secs()))
        }
    }
}
