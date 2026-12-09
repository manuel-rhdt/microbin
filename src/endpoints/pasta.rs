use crate::args::{Args, ARGS};
use crate::endpoints::errors::ErrorTemplate;
use crate::pasta::Pasta;
use crate::util::animalnumbers::to_u64;
use crate::util::auth;
use crate::util::crypto;
use crate::util::db::update;
use crate::util::hashids::to_u64 as hashid_to_u64;
use crate::util::misc::remove_expired;
use crate::AppState;
use actix_multipart::Multipart;
use actix_web::{get, post, web, Error, HttpRequest, HttpResponse};
use askama::Template;

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Template)]
#[template(path = "upload.html", escape = "none")]
struct PastaTemplate<'a> {
    pasta: &'a Pasta,
    args: &'a Args,
}

fn pastaresponse(
    data: web::Data<AppState>,
    id: web::Path<String>,
    password: String,
    skip_increment: bool,
    owner: bool,
) -> HttpResponse {
    // get access to the pasta collection
    let mut pastas = data.pastas.lock().unwrap();

    let id = if ARGS.hash_ids {
        hashid_to_u64(&id).unwrap_or(0)
    } else {
        to_u64(&id.into_inner()).unwrap_or(0)
    };

    // remove expired pastas (including this one if needed)
    remove_expired(&mut pastas);

    // find the index of the pasta in the collection based on u64 id
    let mut index: usize = 0;
    let mut found: bool = false;
    for (i, pasta) in pastas.iter().enumerate() {
        if pasta.id == id {
            index = i;
            found = true;
            break;
        }
    }

    if found {
        // A server-side paste with no password cannot be shown. The one exception is the owner,
        // who just created it and holds a 15 s token for it.
        if pastas[index].encrypt_server
            && !pastas[index].encrypt_client
            && password.is_empty()
            && !owner
        {
            return HttpResponse::Found()
                .append_header((
                    "Location",
                    format!("{}/auth/{}", ARGS.public_path_as_str(), pastas[index].id_as_animals()),
                ))
                .finish();
        }

        if !skip_increment {
            // increment read count
            pastas[index].read_count += 1;

            // save the updated read count
            update(Some(&pastas), Some(&pastas[index]));
        }

        let original_content = pastas[index].content.to_owned();

        // decrypt content temporarily. An owner view has no password (the token is the
        // credential), so the sealed body is what gets rendered — same as the /auth page.
        if password != *"" && !original_content.is_empty() {
            let id_str = pastas[index].id_as_animals();
            let wrapped = pastas[index].encrypted_key.clone();
            match crypto::open_body(&original_content, wrapped.as_deref(), &password, &id_str) {
                Ok(plain) => pastas[index].content.replace_range(.., &plain),
                Err(_) => {
                    return HttpResponse::Found()
                        .append_header((
                            "Location",
                            format!("{}/auth/{}/incorrect", ARGS.public_path_as_str(), id_str),
                        ))
                        .finish()
                }
            }
        }

        // serve pasta in template
        let response = HttpResponse::Ok().content_type("text/html; charset=utf-8").body(
            PastaTemplate {
                pasta: &pastas[index],
                args: &ARGS,
            }
            .render()
            .unwrap(),
        );

        if pastas[index].content != original_content {
            pastas[index].content = original_content;
        }

        // get current unix time in seconds
        let timenow: i64 = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(n) => n.as_secs(),
            Err(_) => {
                log::error!("SystemTime before UNIX EPOCH!");
                0
            }
        } as i64;

        // update last read time
        pastas[index].last_read = timenow;

        // save the updated read count
        update(Some(&pastas), Some(&pastas[index]));

        return response;
    }

    // otherwise send pasta not found error
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(ErrorTemplate { args: &ARGS }.render().unwrap())
}

#[post("/upload/{id}")]
pub async fn postpasta(
    data: web::Data<AppState>,
    id: web::Path<String>,
    payload: Multipart,
) -> Result<HttpResponse, Error> {
    let password = auth::password_from_multipart(payload).await?;
    Ok(pastaresponse(data, id, password, false, false))
}

#[post("/p/{id}")]
pub async fn postshortpasta(
    data: web::Data<AppState>,
    id: web::Path<String>,
    payload: Multipart,
) -> Result<HttpResponse, Error> {
    let password = auth::password_from_multipart(payload).await?;
    Ok(pastaresponse(data, id, password, false, false))
}

#[get("/upload/{id}")]
pub async fn getpasta(
    data: web::Data<AppState>,
    id: web::Path<String>,
    req: HttpRequest,
) -> HttpResponse {
    let mut skip_increment = false;
    let mut owner = false;

    // the user attached an owner_token. likely they're the same user that created the pasta
    // but let's verify it just in case
    if let Some(cookie) = req.cookie("owner_token") {
        if verify_owner_token(cookie.value(), &id) {
            // yay, it really is the same user and their cookie isn't expired
            // so let's skip incrementing the read count
            skip_increment = true;
            owner = true;
        }
    }

    // `?password=…` lets a script read a server-side paste without the auth form
    let password = auth::password_from_query(req.query_string()).unwrap_or_default();

    pastaresponse(data, id, password, skip_increment, owner)
}

// when creating a pasta, the owner is issued a token with a 10-minute expiration
// this token is used to avoid incrementing the read count of the pasta when the owner views it,
// and to let the creator open a server-side encrypted paste without retyping its password
fn verify_owner_token(token: &str, id: &str) -> bool {
    // decode the token
    if let Ok(numbers) = crate::util::hashids::HARSH.decode(token) {
        if numbers.len() == 2 {
            let expiry = numbers[0];
            let token_id = numbers[1];
            let timenow = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

            // verify the token is valid
            let target_id = if ARGS.hash_ids {
                hashid_to_u64(id).unwrap_or(0)
            } else {
                to_u64(id).unwrap_or(0)
            };

            if token_id == target_id && expiry > timenow {
                // yay, it's valid
                return true;
            } else {
                log::debug!(
                    "owner token mismatch: token_id {} vs {} (expired: {})",
                    token_id,
                    target_id,
                    expiry <= timenow
                );
            }
        }
    }
    false
}

#[get("/p/{id}")]
pub async fn getshortpasta(
    data: web::Data<AppState>,
    id: web::Path<String>,
    req: HttpRequest,
) -> HttpResponse {
    // same as /upload/{id}: the short form is the one the copy button hands out, so the
    // creator's own link has to open for them too
    let owner = match req.cookie("owner_token") {
        Some(cookie) => verify_owner_token(cookie.value(), &id),
        None => false,
    };
    let password = auth::password_from_query(req.query_string()).unwrap_or_default();
    pastaresponse(data, id, password, owner, owner)
}

fn urlresponse(data: web::Data<AppState>, id: web::Path<String>) -> HttpResponse {
    // get access to the pasta collection
    let mut pastas = data.pastas.lock().unwrap();

    let id = if ARGS.hash_ids {
        hashid_to_u64(&id).unwrap_or(0)
    } else {
        to_u64(&id.into_inner()).unwrap_or(0)
    };

    // remove expired pastas (including this one if needed)
    remove_expired(&mut pastas);

    // find the index of the pasta in the collection based on u64 id
    let mut index: usize = 0;
    let mut found: bool = false;

    for (i, pasta) in pastas.iter().enumerate() {
        if pasta.id == id {
            index = i;
            found = true;
            break;
        }
    }

    if found {
        // increment read count
        pastas[index].read_count += 1;

        // save the updated read count
        update(Some(&pastas), Some(&pastas[index]));

        // send redirect if it's a url pasta
        if pastas[index].pasta_type == "url" {
            let response = HttpResponse::Found()
                .append_header(("Location", String::from(&pastas[index].content)))
                .finish();

            // get current unix time in seconds
            let timenow: i64 = match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(n) => n.as_secs(),
                Err(_) => {
                    log::error!("SystemTime before UNIX EPOCH!");
                    0
                }
            } as i64;

            // update last read time
            pastas[index].last_read = timenow;

            // save the updated read count
            update(Some(&pastas), Some(&pastas[index]));

            return response;
        // send error if we're trying to open a non-url pasta as a redirect
        } else {
            return HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .body(ErrorTemplate { args: &ARGS }.render().unwrap());
        }
    }

    // otherwise send pasta not found error
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(ErrorTemplate { args: &ARGS }.render().unwrap())
}

#[get("/url/{id}")]
pub async fn redirecturl(data: web::Data<AppState>, id: web::Path<String>) -> HttpResponse {
    urlresponse(data, id)
}

#[get("/u/{id}")]
pub async fn shortredirecturl(data: web::Data<AppState>, id: web::Path<String>) -> HttpResponse {
    urlresponse(data, id)
}

#[get("/raw/{id}")]
pub async fn getrawpasta(
    data: web::Data<AppState>,
    id: web::Path<String>,
    req: HttpRequest,
) -> Result<HttpResponse, Error> {
    // get access to the pasta collection
    let mut pastas = data.pastas.lock().unwrap();

    let id = if ARGS.hash_ids {
        hashid_to_u64(&id).unwrap_or(0)
    } else {
        to_u64(&id.into_inner()).unwrap_or(0)
    };

    // remove expired pastas (including this one if needed)
    remove_expired(&mut pastas);

    // find the index of the pasta in the collection based on u64 id
    let mut index: usize = 0;
    let mut found: bool = false;
    for (i, pasta) in pastas.iter().enumerate() {
        if pasta.id == id {
            index = i;
            found = true;
            break;
        }
    }

    if found {
        if pastas[index].encrypt_server && !pastas[index].encrypt_client {
            // `curl .../raw/<id>?password=…` gets the plaintext body; without a password the
            // form is the only way in, so redirect there as before.
            let password = auth::password_from_query(req.query_string()).unwrap_or_default();
            if password.is_empty() {
                return Ok(HttpResponse::Found()
                    .append_header((
                        "Location",
                        format!(
                            "{}/auth_raw/{}",
                            ARGS.public_path_as_str(),
                            pastas[index].id_as_animals()
                        ),
                    ))
                    .finish());
            }
            let id_str = pastas[index].id_as_animals();
            let wrapped = pastas[index].encrypted_key.clone();
            match crypto::open_body(&pastas[index].content, wrapped.as_deref(), &password, &id_str)
            {
                Ok(plain) => {
                    return Ok(HttpResponse::Ok()
                        .content_type("text/plain; charset=utf-8")
                        .body(plain))
                }
                Err(_) => {
                    return Ok(HttpResponse::Found()
                        .append_header((
                            "Location",
                            format!(
                                "{}/auth_raw/{}/incorrect",
                                ARGS.public_path_as_str(),
                                id_str
                            ),
                        ))
                        .finish())
                }
            }
        }

        // increment read count
        pastas[index].read_count += 1;

        // save the updated read count
        update(Some(&pastas), Some(&pastas[index]));

        // get current unix time in seconds
        let timenow: i64 = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(n) => n.as_secs(),
            Err(_) => {
                log::error!("SystemTime before UNIX EPOCH!");
                0
            }
        } as i64;

        // update last read time
        pastas[index].last_read = timenow;

        // send raw content of pasta
        let response = Ok(HttpResponse::Ok()
            .content_type("text/plain; charset=utf-8")
            .body(pastas[index].content.to_owned()));

        return response;
    }

    // otherwise send pasta not found error as raw text
    Ok(HttpResponse::NotFound()
        .content_type("text/html; charset=utf-8")
        .body(String::from("Upload not found! :-(")))
}

#[post("/raw/{id}")]
pub async fn postrawpasta(
    data: web::Data<AppState>,
    id: web::Path<String>,
    payload: Multipart,
) -> Result<HttpResponse, Error> {
    let password = auth::password_from_multipart(payload).await?;

    // get access to the pasta collection
    let mut pastas = data.pastas.lock().unwrap();

    let id = if ARGS.hash_ids {
        hashid_to_u64(&id).unwrap_or(0)
    } else {
        to_u64(&id.into_inner()).unwrap_or(0)
    };

    // remove expired pastas (including this one if needed)
    remove_expired(&mut pastas);

    // find the index of the pasta in the collection based on u64 id
    let mut index: usize = 0;
    let mut found: bool = false;
    for (i, pasta) in pastas.iter().enumerate() {
        if pasta.id == id {
            index = i;
            found = true;
            break;
        }
    }

    if found {
        if pastas[index].encrypt_server && !pastas[index].encrypt_client && password == *"" {
            return Ok(HttpResponse::Found()
                .append_header((
                    "Location",
                    format!("{}/auth/{}", ARGS.public_path_as_str(), pastas[index].id_as_animals()),
                ))
                .finish());
        }

        // increment read count
        pastas[index].read_count += 1;

        // save the updated read count
        update(Some(&pastas), Some(&pastas[index]));

        let original_content = pastas[index].content.to_owned();

        // decrypt content temporarily
        if password != *"" {
            let id_str = pastas[index].id_as_animals();
            let wrapped = pastas[index].encrypted_key.clone();
            match crypto::open_body(&original_content, wrapped.as_deref(), &password, &id_str) {
                Ok(plain) => pastas[index].content.replace_range(.., &plain),
                Err(_) => {
                    return Ok(HttpResponse::Found()
                        .append_header((
                            "Location",
                            format!("{}/auth/{}/incorrect", ARGS.public_path_as_str(), id_str),
                        ))
                        .finish())
                }
            }
        }

        // get current unix time in seconds
        let timenow: i64 = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(n) => n.as_secs(),
            Err(_) => {
                log::error!("SystemTime before UNIX EPOCH!");
                0
            }
        } as i64;

        // update last read time
        pastas[index].last_read = timenow;

        // save the updated read count
        update(Some(&pastas), Some(&pastas[index]));

        // send raw content of pasta
        let response = Ok(HttpResponse::Ok()
            .content_type("text/plain; charset=utf-8")
            .body(pastas[index].content.to_owned()));

        if pastas[index].content != original_content {
            pastas[index].content = original_content;
        }

        return response;
    }

    // otherwise send pasta not found error as raw text
    Ok(HttpResponse::NotFound()
        .content_type("text/html; charset=utf-8")
        .body(String::from("Upload not found! :-(")))
}

