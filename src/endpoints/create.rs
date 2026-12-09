use crate::pasta::{Pasta, PastaFile};
use crate::util::animalnumbers::to_animal_names;
use crate::util::db::insert;
use crate::util::hashids::to_hashids;
use crate::util::misc::is_valid_url;
use crate::util::crypto;
use crate::args::{Args, ARGS};
use crate::AppState;
use actix_multipart::Multipart;
use actix_web::error::{ErrorBadRequest, ErrorInternalServerError};
use actix_web::cookie::Cookie;
use actix_web::{get, web, Error, HttpResponse, Responder};
use askama::Template;
use bytes::BytesMut;
use bytesize::ByteSize;
use futures::TryStreamExt;
use log::warn;
use rand::Rng;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate<'a> {
    args: &'a Args,
    status: String,
    default_privacy_value: String,
    max_expiry_index: usize,
}

#[get("/")]
pub async fn index() -> impl Responder {
    HttpResponse::Ok().content_type("text/html; charset=utf-8").body(
        IndexTemplate {
            args: &ARGS,
            status: String::from(""),
            default_privacy_value: ARGS.default_privacy.as_ref().map_or_else(|| String::from("public"), |s| s.clone()),
            max_expiry_index: ARGS.max_expiry_index(),
        }
        .render()
        .unwrap(),
    )
}

#[get("/{status}")]
pub async fn index_with_status(param: web::Path<String>) -> HttpResponse {
    let status = param.into_inner();

    return HttpResponse::Ok().content_type("text/html; charset=utf-8").body(
        IndexTemplate {
            args: &ARGS,
            status,
            default_privacy_value: ARGS.default_privacy.as_ref().map_or_else(|| String::from("public"), |s| s.clone()),
            max_expiry_index: ARGS.max_expiry_index(),
        }
        .render()
        .unwrap(),
    );
}

const EXPIRATION_OPTIONS: &[&str] = &[
    "1min",
    "10min",
    "1hour",
    "24hour",
    "3days",
    "1week",
    "1month",
    "6months",
    "1year",
    "2years",
    "4years",
    "8years",
    "16years",
    "never",
];

pub fn expiration_to_timestamp(expiration: &str, timenow: i64) -> i64 {
    match expiration {
        "1min" => timenow + 60,
        "10min" => timenow + 60 * 10,
        "1hour" => timenow + 60 * 60,
        "24hour" => timenow + 60 * 60 * 24,
        "3days" => timenow + 60 * 60 * 24 * 3,
        "1week" => timenow + 60 * 60 * 24 * 7,
        "1month" => timenow + 60 * 60 * 24 * 30,
        "6months" => timenow + 60 * 60 * 24 * 30 * 6,
        "1year" => timenow + 60 * 60 * 24 * 365,
        "2years" => timenow + 60 * 60 * 24 * 365 * 2,
        "4years" => timenow + 60 * 60 * 24 * 365 * 4,
        "8years" => timenow + 60 * 60 * 24 * 365 * 8,
        "16years" => timenow + 60 * 60 * 24 * 365 * 16,
        "never" => {
            if ARGS.eternal_pasta {
                0
            } else {
                timenow + 60 * 60 * 24 * 7
            }
        }
        _ => {
            log::error!("{}", "Unexpected expiration time!");
            timenow + 60 * 60 * 24 * 7
        }
    }
}

pub fn is_valid_expiration(expiration: &str, max_expiry: &str) -> bool {
    let max_index = EXPIRATION_OPTIONS.iter().position(|&x| x == max_expiry).unwrap_or(5);
    let current_index = EXPIRATION_OPTIONS.iter().position(|&x| x == expiration).unwrap_or(0);
    current_index <= max_index
}

pub async fn create(
    data: web::Data<AppState>,
    mut payload: Multipart,
) -> Result<HttpResponse, Error> {
    let timenow: i64 = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(n) => n.as_secs(),
        Err(_) => {
            log::error!("SystemTime before UNIX EPOCH!");
            0
        }
    } as i64;

    let mut new_pasta = Pasta {
        id: rand::thread_rng().gen::<u16>() as u64,
        content: String::from(""),
        file: None,
        extension: String::from(""),
        private: false,
        readonly: false,
        editable: ARGS.editable,
        encrypt_server: false,
        encrypted_key: Some(String::from("")),
        encrypt_client: false,
        created: timenow,
        read_count: 0,
        burn_after_reads: 0,
        last_read: timenow,
        pasta_type: String::from(""),
        expiration: expiration_to_timestamp(&ARGS.default_expiry, timenow),
        attachments: None,
    };

    let mut plain_key: String = String::from("");
    let mut uploader_password = String::from("");

    while let Some(mut field) = payload.try_next().await? {
        let Some(field_name) = field.name() else {
            continue;
        };
        match field_name {
            "uploader_password" => {
                while let Some(chunk) = field.try_next().await? {
                    uploader_password
                        .push_str(std::str::from_utf8(&chunk).unwrap().to_string().as_str());
                }
                continue;
            }
            // Client-side pastes keep their DEK in the URL fragment; these two fields are
            // drained so multipart parsing stays in order and nothing is stored.
            "random_key" | "encrypted_random_key" => {
                while field.try_next().await?.is_some() {}
                continue;
            }
            "privacy" => {
                while let Some(chunk) = field.try_next().await? {
                    let privacy = std::str::from_utf8(&chunk).unwrap();
                    new_pasta.private = match privacy {
                        "public" => false,
                        _ => true,
                    };
                    new_pasta.readonly = match privacy {
                        "readonly" if ARGS.enable_readonly => true,
                        _ => false,
                    };
                    new_pasta.encrypt_client = match privacy {
                        "secret" => true,
                        _ => false,
                    };
                    new_pasta.encrypt_server = match privacy {
                        "private" => true,
                        "secret" => true,
                        _ => false,
                    };
                }
            }
            "plain_key" => {
                while let Some(chunk) = field.try_next().await? {
                    plain_key = std::str::from_utf8(&chunk).unwrap().to_string();
                }
                continue;
            }

            "expiration" => {
                let mut expiration_str = String::new();
                while let Some(chunk) = field.try_next().await? {
                    expiration_str = std::str::from_utf8(&chunk).unwrap().to_string();
                }

                if !is_valid_expiration(&expiration_str, &ARGS.max_expiry) {
                    return Err(ErrorBadRequest("Expiration exceeds maximum allowed"));
                }

                new_pasta.expiration = expiration_to_timestamp(&expiration_str, timenow);
                continue;
            }
            "burn_after" => {
                while let Some(chunk) = field.try_next().await? {
                    new_pasta.burn_after_reads = match std::str::from_utf8(&chunk).unwrap() {
                        "1" => 1,
                        "10" => 10,
                        "100" => 100,
                        "1000" => 1000,
                        "10000" => 10000,
                        "0" => 0,
                        _ => {
                            log::error!("{}", "Unexpected burn after value!");
                            0
                        }
                    };
                }

                continue;
            }
            "content" => {
                let mut buf = BytesMut::new();
                while let Some(chunk) = field.try_next().await? {
                    buf.extend_from_slice(&chunk);
                }
                if !buf.is_empty() {
                    new_pasta.content = String::from_utf8(buf.to_vec())
                        .map_err(|_| ErrorBadRequest("Invalid UTF-8 in content"))?;
                    new_pasta.pasta_type = if is_valid_url(new_pasta.content.as_str()) {
                        String::from("url")
                    } else {
                        String::from("text")
                    };
                }
                continue;
            }
            "syntax_highlight" => {
                while let Some(chunk) = field.try_next().await? {
                    new_pasta.extension = std::str::from_utf8(&chunk).unwrap().to_string();
                }
                continue;
            }
            "file" => {
                if ARGS.no_file_upload {
                    continue;
                }

                let path = field.content_disposition().and_then(|cd| cd.get_filename());

                let path = match path {
                    Some("") => continue,
                    Some(p) => p,
                    None => continue,
                };

                let mut file = match PastaFile::from_unsanitized(path) {
                    Ok(f) => f,
                    Err(e) => {
                        warn!("Unsafe file name: {e:?}");
                        continue;
                    }
                };

                if let Err(e) = std::fs::create_dir_all(format!(
                    "{}/attachments/{}",
                    ARGS.data_dir,
                    &new_pasta.id_as_animals()
                )) {
                    log::error!("Failed to create directory: {}", e);
                    return Err(actix_web::error::ErrorInternalServerError(
                        "Failed to create attachment directory",
                    ));
                }

                let filepath = format!(
                    "{}/attachments/{}/{}",
                    ARGS.data_dir,
                    &new_pasta.id_as_animals(),
                    &file.name()
                );

                let mut f = web::block(|| std::fs::File::create(filepath)).await??;
                let mut size = 0;
                while let Some(chunk) = field.try_next().await? {
                    size += chunk.len();
                    if (new_pasta.encrypt_server
                        && size > ARGS.max_file_size_encrypted_mb * 1024 * 1024)
                        || size > ARGS.max_file_size_unencrypted_mb * 1024 * 1024
                    {
                        return Err(ErrorBadRequest("File exceeded size limit."));
                    }
                    f = web::block(move || f.write_all(&chunk).map(|_| f)).await??;
                }

                file.size = ByteSize::b(size as u64);

                if new_pasta.file.is_none() {
                    new_pasta.file = Some(file);
                } else {
                    if new_pasta.attachments.is_none() {
                        new_pasta.attachments = Some(Vec::new());
                    }
                    new_pasta.attachments.as_mut().unwrap().push(file);
                }
                
                new_pasta.pasta_type = String::from("text");
            }
            field => {
                log::error!("Unexpected multipart field:  {}", field);
            }
        }
    }

    if ARGS.readonly && ARGS.uploader_password.is_some() {
        if uploader_password.trim() != ARGS.uploader_password.as_ref().unwrap().trim() {
            log::warn!("Uploader password mismatch. Input length: {}, Expected length: {}", uploader_password.trim().len(), ARGS.uploader_password.as_ref().unwrap().trim().len());
            return Ok(HttpResponse::Found()
                .append_header(("Location", format!("{}/incorrect", ARGS.public_path_as_str())))
                .finish());
        }
    }

    let id = new_pasta.id;
    let crypto_id = new_pasta.id_as_animals();

    // "Require a password to retrieve" is the whole point of these two levels; an empty one
    // would silently store a guessable key.
    if ((new_pasta.encrypt_server && !new_pasta.encrypt_client) || new_pasta.readonly)
        && plain_key.is_empty()
    {
        return Err(ErrorBadRequest("This upload type requires a password"));
    }

    // Read-only pastes keep their body in the clear; the password only guards edits, so it is
    // stored as a verifier and never used as a key.
    if plain_key != *"" && new_pasta.readonly {
        new_pasta.encrypted_key = Some(crypto::verifier_field(&plain_key).map_err(|e| {
            log::error!("{}", e);
            ErrorInternalServerError("Failed to set upload password")
        })?);
    }

    // Server-side private: one DEK for the body and every attachment. A client-side (secret)
    // paste brings its own key and the server never holds it, so there is nothing to derive.
    let mut dek: Option<[u8; crypto::DEK_LEN]> = None;
    if new_pasta.encrypt_server && !new_pasta.readonly && !new_pasta.encrypt_client {
        let key = crypto::new_dek().map_err(|e| {
            log::error!("{}", e);
            ErrorInternalServerError("Failed to generate upload key")
        })?;
        new_pasta.encrypted_key =
            Some(crypto::wrap_field(&key, &plain_key, &crypto_id).map_err(|e| {
                log::error!("{}", e);
                ErrorInternalServerError("Failed to wrap upload key")
            })?);
        dek = Some(key);
    }

    if let Some(key) = dek {
        if new_pasta.content != *"" {
            new_pasta.content = crypto::seal_body(&new_pasta.content, &key, &crypto_id).map_err(
                |e| {
                    log::error!("{}", e);
                    ErrorInternalServerError("Failed to encrypt upload")
                },
            )?;
        }
    }

    if new_pasta.encrypt_server && !new_pasta.readonly {
        let mut files_to_encrypt: Vec<&PastaFile> = Vec::new();
        if let Some(file) = &new_pasta.file {
            files_to_encrypt.push(file);
        }
        if let Some(attachments) = &new_pasta.attachments {
            for attachment in attachments {
                files_to_encrypt.push(attachment);
            }
        }

        // Client-side pastes arrive with sealed bytes; nothing to do. Server-side pastes get
        // the same DEK as the body.
        if !new_pasta.encrypt_client {
            for file in files_to_encrypt {
                let filepath = format!(
                    "{}/attachments/{}/{}",
                    ARGS.data_dir,
                    &new_pasta.id_as_animals(),
                    &file.name()
                );
                if let Some(key) = dek {
                    if let Err(e) = crypto::seal_file_in_place(std::path::Path::new(&filepath), &key)
                    {
                        log::error!("Failed to encrypt attachment {}: {}", file.name(), e);
                        return Err(ErrorInternalServerError("Failed to encrypt attachment"));
                    }
                }
            }
        }
    }

    let encrypt_server = new_pasta.encrypt_server;
    let encrypt_client = new_pasta.encrypt_client;

    {
        let mut pastas = data.pastas.lock().unwrap();
        pastas.push(new_pasta);

        for (_, pasta) in pastas.iter().enumerate() {
            if pasta.id == id {
                insert(Some(&pastas), Some(pasta));
            }
        }
    }

    let slug = if ARGS.hash_ids {
        to_hashids(id)
    } else {
        to_animal_names(id)
    };

    // Generate the owner token before the branch: a private paste's creator needs it too, both
    // to skip the read counter and to open the paste they set a password for a second ago.
    let timenow = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // 10 minutes, not 15 s: the token is bound to one paste id and only skips a read counter
    // and the password prompt for that paste. Upstream's 15 s expiry is shorter than the
    // round trip itself (discover HEAD, AAAA and TCP connect cost ~17 s), so the owner's
    // first view of their own paste already arrived expired.
    let expiry = timenow + 600;

    // Use global HARSH instance
    let encoded_token = crate::util::hashids::HARSH.encode(&[expiry, id]);

    // a private paste points at the form so the creator can copy the link (and sees the body,
    // because the owner token travels with the cookie)
    let redirect = if encrypt_server && !encrypt_client {
        format!("{}/auth/{}/success", ARGS.public_path_as_str(), slug)
    } else {
        format!("{}/upload/{}", ARGS.public_path_as_str(), slug)
    };

    Ok(HttpResponse::Found()
        .append_header(("Location", redirect))
        .cookie(
            Cookie::build("owner_token", encoded_token)
                .path("/")
                .max_age(actix_web::cookie::time::Duration::seconds(600))
                .finish(),
        )
        .finish())
}
