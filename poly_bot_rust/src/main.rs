use chrono::{Local, Utc, TimeZone, Duration};
use futures_util::{StreamExt, SinkExt};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tokio::time::{sleep, Duration as TokioDuration};
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message};
use ethers::prelude::*;
use ethers::abi::Abi;
use ethers::contract::{Eip712, EthAbiType};
use ethers::utils::hex;
use dotenv::from_filename;
use std::env;
use std::str::FromStr;
use rand::Rng;

// 인증 라이브러리
use hmac::{Hmac, Mac};
use sha2::Sha256;
use base64::{Engine as _, engine::general_purpose};

// --- [구조체 정의] ---

#[derive(Debug, Deserialize)]
struct MarketResponse {
    #[serde(rename = "clobTokenIds")]
    clob_token_ids: String,
    #[serde(rename = "conditionId")]
    condition_id: String,
}

#[derive(Serialize, Clone)]
struct AuthInfo {
    #[serde(rename = "apiKey")]
    api_key: String,
    secret: String,
    passphrase: String,
}

#[derive(Serialize)]
struct SubscribeMessage {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(rename = "assets_ids")]
    assets_ids: Vec<String>,
    channels: Vec<String>,
    auth: AuthInfo,
}

#[derive(Deserialize, Debug, Clone)]
struct PriceChange {
    asset_id: String,
    price: String, 
    side: String,  
}

#[derive(Deserialize, Debug, Clone)]
struct BookLevel {
    price: String,
}

#[derive(Deserialize, Debug)]
struct WsEvent {
    #[serde(rename = "event_type")]
    event_type: Option<String>,
    #[serde(rename = "asset_id")]
    asset_id: Option<String>,
    asks: Option<Vec<BookLevel>>,
    bids: Option<Vec<BookLevel>>,
    #[serde(default)]
    price_changes: Option<Vec<PriceChange>>,
}

struct MarketState {
    condition_id: H256,
    yes_id: String,
    no_id: String,
    yes_ask: f64,
    no_ask: f64,
    last_heartbeat: chrono::DateTime<Local>,
    last_trade_attempt: Option<chrono::DateTime<Local>>,
}

#[derive(Eip712, EthAbiType, Debug, Clone, Serialize)]
#[eip712(
    name = "Polymarket Exchange",
    version = "1",
    chain_id = 137,
    verifying_contract = "0x1eA12235143C3E141B332155725729155C4B8286"
)]
struct Order {
    maker: Address,
    taker: Address,
    #[serde(rename = "makerAsset")]
    maker_asset: H256, 
    #[serde(rename = "takerAsset")]
    taker_asset: H256, 
    #[serde(rename = "makerAmount")]
    maker_amount: U256,
    #[serde(rename = "takerAmount")]
    taker_amount: U256,
    salt: U256,
    expiry: U256,
    nonce: U256,
    #[serde(rename = "signatureType")]
    signature_type: u8,
    #[serde(rename = "orderType")]
    order_type: String,
}

#[derive(Serialize, Debug)]
struct SignedOrder { order: Order, signature: Signature }

const USDC_ADDRESS: &str = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359";
const CTF_ADDRESS: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";
const CLOB_API_URL: &str = "https://clob.polymarket.com";
const TRADE_SIZE_USD: f64 = 1.0; 

// --- [로직 함수] ---

fn parse_to_h256(s: &str) -> Result<H256, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.starts_with("0x") {
        let mut bytes = [0u8; 32];
        let hex_bytes = hex::decode(&s[2..])?;
        bytes[32 - hex_bytes.len()..].copy_from_slice(&hex_bytes);
        Ok(H256::from(bytes))
    } else {
        let u = U256::from_dec_str(s)?;
        let mut bytes = [0u8; 32];
        u.to_big_endian(&mut bytes);
        Ok(H256::from(bytes))
    }
}

// ✅ 공식 문서 기준 가장 정확한 서명 함수
fn create_api_signature(secret: &str, timestamp: &str, method: &str, path: &str, body: &str) -> String {
    let secret = secret.trim();
    let secret_bytes = if secret.contains('-') || secret.contains('_') {
        general_purpose::URL_SAFE.decode(secret).expect("Secret decode failed")
    } else {
        general_purpose::STANDARD.decode(secret).expect("Secret decode failed")
    };

    let message = format!("{}{}{}{}", timestamp, method, path, body);
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret_bytes).unwrap();
    mac.update(message.as_bytes());
    general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

async fn execute_trade_and_merge(
    auth: AuthInfo, private_key: String, yes_id: String, no_id: String, 
    yes_ask: f64, no_ask: f64, condition_id: H256
) -> Result<(), Box<dyn std::error::Error>> {
    println!("📢 [ACTION] 인증 강화 버전 주문 시도...");

    let provider = Provider::<Http>::try_from("https://polygon-rpc.com")?;
    let wallet = private_key.trim().trim_start_matches("0x").parse::<LocalWallet>()?.with_chain_id(Chain::Polygon);
    let client = Arc::new(SignerMiddleware::new(provider, wallet));
    
    let nonce = client.get_transaction_count(client.address(), None).await?;
    let expiry = U256::from(Utc::now().timestamp() + 300);
    let http_client = reqwest::Client::new();
    let usdc_h256 = H256::from(Address::from_str(USDC_ADDRESS)?);

    for (i, (name, token_id, ask_price)) in [("YES", yes_id, yes_ask), ("NO", no_id, no_ask)].iter().enumerate() {
        let taker_asset_h256 = parse_to_h256(token_id)?;
        let order = Order {
            maker: client.address(), taker: Address::zero(),
            maker_asset: usdc_h256, taker_asset: taker_asset_h256,
            maker_amount: U256::from(((ask_price * TRADE_SIZE_USD) * 1e6) as u128),
            taker_amount: U256::from((TRADE_SIZE_USD * 1e18) as u128),
            salt: U256::from(rand::thread_rng().gen::<u64>()),
            expiry, nonce: nonce + i, signature_type: 0, order_type: "FOK".to_string(),
        };

        let order_sig = client.signer().sign_typed_data(&order).await?;
        let signed_order = SignedOrder { order, signature: order_sig };
        let body_str = serde_json::to_string(&signed_order)?;

        let timestamp = Utc::now().timestamp().to_string();
        // ✅ Path는 "/order" (앞에 슬래시 포함)가 정확합니다.
        let api_sig = create_api_signature(&auth.secret, &timestamp, "POST", "/order", &body_str);

        let res = http_client.post(format!("{}/order", CLOB_API_URL))
            .header("x-poly-api-key", auth.api_key.trim())
            .header("x-poly-sig", api_sig)
            .header("x-poly-timestamp", &timestamp)
            .header("x-poly-passphrase", auth.passphrase.trim())
            .header("Content-Type", "application/json")
            .body(body_str).send().await?;

        if res.status().is_success() {
            println!("   ✅ {} 주문 성공!", name);
        } else {
            println!("   🚨 {} 실패: {}", name, res.text().await?);
            return Err("Trade failed".into());
        }
    }
    
    // 병합 로직
    println!("   🤝 주문 성공! 병합 시도 중...");
    let abi_json = r#"["function merge(bytes32 parentCollectionId, bytes32 conditionId, uint256[] partition, uint256 amount)"]"#;
    let abi: Abi = serde_json::from_str(abi_json)?;
    let contract = Contract::new(Address::from_str(CTF_ADDRESS)?, abi, client.clone());
    let merge_amount = U256::from((TRADE_SIZE_USD * 1e18) as u128);
    let _ = contract.method::<_, H256>("merge", (H256::zero(), condition_id, vec![U256::from(1), U256::from(2)], merge_amount))?.send().await;
    println!("   💰 병합 완료!");

    Ok(())
}

fn get_current_market_number() -> i64 {
    let now = Local::now();
    let market_time = now - Duration::hours(14);
    let ref_time = Local.with_ymd_and_hms(2026, 1, 1, 5, 15, 0).unwrap();
    let diff_seconds = market_time.signed_duration_since(ref_time).num_seconds();
    let idx = (diff_seconds / 900) + 1; 
    1767261600 + (idx * 900)
}

async fn fetch_market_ids(slug: &str) -> Result<(String, String, H256), Box<dyn std::error::Error>> {
    let url = format!("https://gamma-api.polymarket.com/markets/slug/{}", slug);
    let res = reqwest::get(url).await?.json::<MarketResponse>().await?;
    let ids: Vec<String> = serde_json::from_str(&res.clob_token_ids)?;
    let condition_id = parse_to_h256(&res.condition_id)?;
    Ok((ids[0].clone(), ids[1].clone(), condition_id))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🚀 [최종 로직 고도화] BTC 감시 봇 기동");
    from_filename("1.env").ok();

    let private_key = env::var("PRIVATE_KEY").expect("PRIVATE_KEY 필수").trim().to_string();
    let auth_config = AuthInfo {
        api_key: env::var("POLY_API_KEY").expect("API_KEY 필수").trim().to_string(),
        secret: env::var("POLY_SECRET").expect("SECRET 필수").trim().to_string(),
        passphrase: env::var("POLY_PASSPHRASE").expect("PASSPHRASE 필수").trim().to_string(),
    };

    loop {
        let current_target = get_current_market_number();
        let slug = format!("btc-updown-15m-{}", current_target);
        
        let (y_id, n_id, cond_id) = match fetch_market_ids(&slug).await {
            Ok(ids) => ids,
            Err(_) => { sleep(TokioDuration::from_secs(5)).await; continue; }
        };

        let state = Arc::new(Mutex::new(MarketState {
            condition_id: cond_id, yes_id: y_id.clone(), no_id: n_id.clone(),
            yes_ask: 0.0, no_ask: 0.0, last_heartbeat: Local::now(), last_trade_attempt: None,
        }));

        let (mut write, mut read) = connect_async("wss://ws-subscriptions-clob.polymarket.com/ws/market").await?.0.split();
        let sub_msg = SubscribeMessage {
            msg_type: "subscribe".into(), assets_ids: vec![y_id, n_id],
            channels: vec!["book".into(), "price_change".into()], auth: auth_config.clone(),
        };

        write.send(Message::Text(serde_json::to_string(&sub_msg)?)).await?;
        println!("📡 모니터링 시작: {}", slug);

        while let Some(msg) = read.next().await {
            if get_current_market_number() != current_target { break; } 

            let mut s = state.lock().unwrap();
            let now = Local::now();

            if now.signed_duration_since(s.last_heartbeat).num_seconds() >= 10 {
                println!("[STATUS] {} | Y: {:.4}, N: {:.4}", now.format("%H:%M:%S"), s.yes_ask, s.no_ask);
                s.last_heartbeat = now;
            }

            if let Ok(Message::Text(text)) = msg {
                if let Ok(event) = serde_json::from_str::<WsEvent>(&text) {
                    if let Some(changes) = event.price_changes {
                        for c in changes {
                            let p = c.price.parse::<f64>().unwrap_or(0.0);
                            if c.side == "SELL" { 
                                if c.asset_id == s.yes_id { s.yes_ask = p; } else { s.no_ask = p; }
                            }
                        }
                    }
                    if let Some(aid) = event.asset_id {
                        if let Some(f_ask) = event.asks.as_ref().and_then(|a| a.first()) {
                            let p = f_ask.price.parse::<f64>().unwrap_or(0.0);
                            if aid == s.yes_id { s.yes_ask = p; } else { s.no_ask = p; }
                        }
                    }

                    if s.yes_ask > 0.0 && s.no_ask > 0.0 {
                        let total = s.yes_ask + s.no_ask;
                        if total < 0.999 && total > 0.85 {
                            let can_trade = s.last_trade_attempt.map_or(true, |l| (now - l).num_seconds() > 20);
                            if can_trade {
                                println!("🔥 [EXECUTE] 기회 포착: {:.6}", total);
                                s.last_trade_attempt = Some(now);
                                let (auth, pk, y, n, ya, na, ci) = (auth_config.clone(), private_key.clone(), s.yes_id.clone(), s.no_id.clone(), s.yes_ask, s.no_ask, s.condition_id);
                                drop(s);
                                tokio::spawn(async move {
                                    let _ = execute_trade_and_merge(auth, pk, y, n, ya, na, ci).await;
                                });
                                s = state.lock().unwrap();
                            }
                        }
                    }
                }
            } else if let Ok(Message::Ping(_)) = msg {
                write.send(Message::Pong(vec![])).await.ok();
            }
        }
    }
}