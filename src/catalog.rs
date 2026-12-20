//! Canonical Paymos platform catalog: hosts, headers, 5 supported crypto assets
//! (4 stablecoins and gold-backed `XAUT`), 13 mainnet deposit networks (11 withdrawal
//! and Payment Channel networks), 45 ISO 4217 fiat currencies, fixed-decimal monetary
//! amount validation, 9 canonical wire invoice statuses with monotonic transitions,
//! and 18 canonical webhook event types.
//!
//! This module is 100% browser- and WebAssembly-safe and contains zero credentials.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

/// Single shared Paymos Merchant API host for both Production and Sandbox.
///
/// Production vs. Sandbox is selected solely by the API key prefix
/// (`pk_live_*` / `rk_live_*` vs. `pk_test_*` / `rk_test_*`).
pub const API_BASE_URL: &str = "https://api.paymos.io";

/// Primary Hosted Checkout origin (`https://checkout.paymos.io/invoice/{id}`).
pub const CHECKOUT_ORIGIN: &str = "https://checkout.paymos.io";

/// Short Hosted Checkout origin (`https://pay.paymos.io/i/{id}`).
pub const SHORT_CHECKOUT_ORIGIN: &str = "https://pay.paymos.io";

/// Paymos Merchant Dashboard origin.
pub const APP_ORIGIN: &str = "https://app.paymos.io";

/// Primary Hosted Checkout hostname (`checkout.paymos.io`).
pub const CHECKOUT_HOST: &str = "checkout.paymos.io";

/// Short Hosted Checkout hostname (`pay.paymos.io`).
pub const SHORT_CHECKOUT_HOST: &str = "pay.paymos.io";

/// Canonical HTTP `Authorization` scheme (`HMAC-SHA256 {api_key}:{base64_hmac_sha256}`).
pub const AUTH_SCHEME: &str = "HMAC-SHA256";

/// Canonical request timestamp header name (`X-Request-Timestamp`).
pub const REQUEST_TIMESTAMP_HEADER: &str = "X-Request-Timestamp";

/// Canonical webhook signature header name (`X-Webhook-Signature`).
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-Webhook-Signature";

/// Canonical RFC 9457 error type URI prefix.
pub const PROBLEM_TYPE_BASE: &str = "https://paymos.io/docs/errors/codes#";

/// Canonical anonymous unsigned system-time endpoint path.
pub const TIME_PATH: &str = "/v1/time";

/// Canonical `User-Agent` header value prefixed with `paymos-` per contract.
pub const USER_AGENT: &str = concat!("paymos-yew/", env!("CARGO_PKG_VERSION"));

/// Standard Paymos incoming processing fee per settled incoming transfer.
pub const STANDARD_PROCESSING_FEE_PERCENT: &str = "1.0%";

/// High-volume incoming processing fee floor available on request.
pub const HIGH_VOLUME_PROCESSING_FEE_FLOOR: &str = "0.3% on request";

/// Canonical Paymos withdrawal commission disclosure.
pub const WITHDRAWAL_COMMISSION_NOTE: &str =
    "0% Paymos withdrawal commission (disclosed subsidised network fee only)";

/// Canonical Paymos custody and double-entry ledger model description.
pub const CUSTODY_MODEL: &str = "Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger)";

/// Canonical Paymos self-serve onboarding description (present tense).
pub const ONBOARDING_MODEL: &str =
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up";

/// Classification of a supported Paymos crypto settlement asset.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// USD-pegged stablecoin (2 invoice decimal places).
    Stablecoin,
    /// Gold-backed real-world asset (`XAUT`, 6 invoice decimal places).
    GoldBacked,
}

impl AssetKind {
    /// Returns the canonical snake-case wire/attribute identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stablecoin => "stablecoin",
            Self::GoldBacked => "gold_backed",
        }
    }

    /// Returns a human-readable badge label for UI display.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stablecoin => "Stablecoin",
            Self::GoldBacked => "Gold-backed",
        }
    }
}

/// Metadata for one of the 5 supported Paymos crypto settlement assets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CryptoAsset {
    /// Asset code (e.g. `USDT`, `XAUT`).
    pub code: &'static str,
    /// Human-readable asset name.
    pub name: &'static str,
    /// Asset class (`Stablecoin` vs `GoldBacked`).
    pub kind: AssetKind,
    /// Canonical invoice decimal places (`2` for stablecoins, `6` for gold-backed `XAUT`).
    pub invoice_decimals: u8,
}

/// The 4 supported stablecoins (2 invoice decimal places).
///
/// Gold-backed `XAUT` is tracked strictly separately in [`GOLD_BACKED_ASSETS`].
pub const STABLECOINS: [&str; 4] = ["USDT", "USDC", "USD1", "DAI"];

/// The 1 supported gold-backed asset (6 invoice decimal places).
pub const GOLD_BACKED_ASSETS: [&str; 1] = ["XAUT"];

/// All 5 supported Paymos crypto settlement assets:
/// 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
pub const CRYPTO_ASSETS: [CryptoAsset; 5] = [
    CryptoAsset {
        code: "USDT",
        name: "Tether USD",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "USDC",
        name: "USD Coin",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "USD1",
        name: "World Liberty Financial USD",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "DAI",
        name: "Dai",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "XAUT",
        name: "Tether Gold",
        kind: AssetKind::GoldBacked,
        invoice_decimals: 6,
    },
];

/// Blockchain address family for a supported Paymos mainnet network.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressGroup {
    /// Tron (`TRC20`).
    Tron,
    /// Ethereum Virtual Machine chains (`ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`).
    Evm,
    /// TON (`TON`).
    Ton,
    /// Solana (`SOL`).
    Solana,
    /// NEAR (`NEAR`, deposit-only).
    Near,
    /// Sui (`SUI`, deposit-only).
    Sui,
}

impl AddressGroup {
    /// Returns the snake-case identifier for this address family.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tron => "tron",
            Self::Evm => "evm",
            Self::Ton => "ton",
            Self::Solana => "solana",
            Self::Near => "near",
            Self::Sui => "sui",
        }
    }
}

/// Metadata for one of the 13 Paymos mainnet networks.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NetworkInfo {
    /// Canonical Paymos API wire network code (e.g. `TRC20`, `ERC20`, `TON`).
    pub code: &'static str,
    /// Human-readable mainnet network name.
    pub name: &'static str,
    /// Whether invoice deposits are supported (`true` for all 13 mainnet networks).
    pub supports_deposit: bool,
    /// Whether Payment Channels are supported (`false` for deposit-only `NEAR` and `SUI`).
    pub supports_payment_channel: bool,
    /// Whether merchant withdrawals are supported (`false` for deposit-only `NEAR` and `SUI`).
    pub supports_withdrawal: bool,
    /// Address family used by this network.
    pub address_group: AddressGroup,
    /// Accepted Paymos settlement assets on this mainnet network.
    pub supported_assets: &'static [&'static str],
}

impl NetworkInfo {
    /// Returns `true` if this network accepts invoice deposits only (`NEAR` or `SUI`).
    #[must_use]
    pub const fn is_deposit_only(&self) -> bool {
        self.supports_deposit && !self.supports_withdrawal && !self.supports_payment_channel
    }

    /// Returns `true` if `asset_code` is accepted on this network.
    #[must_use]
    pub fn supports_asset(&self, asset_code: &str) -> bool {
        self.supported_assets.contains(&asset_code)
    }
}

/// All 13 mainnet networks supported for invoice deposits (`NEAR` and `SUI` are deposit-only).
pub const DEPOSIT_NETWORKS: [&str; 13] = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL",
    "NEAR", "SUI", "PLASMA",
];

/// All 11 mainnet networks supported for merchant withdrawals (`NEAR` and `SUI` excluded).
pub const WITHDRAWAL_NETWORKS: [&str; 11] = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL",
    "PLASMA",
];

/// All 11 mainnet networks supported for Payment Channels (`NEAR` and `SUI` excluded).
pub const PAYMENT_CHANNEL_NETWORKS: [&str; 11] = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL",
    "PLASMA",
];

/// The 2 deposit-only mainnet networks (invoice deposits only; not withdrawals or Payment Channels).
pub const DEPOSIT_ONLY_NETWORKS: [&str; 2] = ["NEAR", "SUI"];

/// Full canonical metadata catalog for all 13 Paymos mainnet networks.
pub const NETWORKS: [NetworkInfo; 13] = [
    NetworkInfo {
        code: "TRC20",
        name: "Tron",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Tron,
        supported_assets: &["USDT"],
    },
    NetworkInfo {
        code: "ERC20",
        name: "Ethereum",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT", "USDC", "USD1", "DAI", "XAUT"],
    },
    NetworkInfo {
        code: "BEP20",
        name: "BNB Smart Chain",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT", "USDC"],
    },
    NetworkInfo {
        code: "POLYGON",
        name: "Polygon",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT", "USDC"],
    },
    NetworkInfo {
        code: "ARBITRUM",
        name: "Arbitrum",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT", "USDC"],
    },
    NetworkInfo {
        code: "OPTIMISM",
        name: "Optimism",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT", "USDC"],
    },
    NetworkInfo {
        code: "BASE",
        name: "Base",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDC"],
    },
    NetworkInfo {
        code: "TON",
        name: "TON",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Ton,
        supported_assets: &["USDT"],
    },
    NetworkInfo {
        code: "AVAX",
        name: "Avalanche",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT", "USDC"],
    },
    NetworkInfo {
        code: "SOL",
        name: "Solana",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Solana,
        supported_assets: &["USDT", "USDC", "USD1"],
    },
    NetworkInfo {
        code: "NEAR",
        name: "NEAR",
        supports_deposit: true,
        supports_payment_channel: false,
        supports_withdrawal: false,
        address_group: AddressGroup::Near,
        supported_assets: &["USDT", "USDC"],
    },
    NetworkInfo {
        code: "SUI",
        name: "Sui",
        supports_deposit: true,
        supports_payment_channel: false,
        supports_withdrawal: false,
        address_group: AddressGroup::Sui,
        supported_assets: &["USDC"],
    },
    NetworkInfo {
        code: "PLASMA",
        name: "Plasma",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
        supported_assets: &["USDT"],
    },
];

/// Supported ISO 4217 fiat currency metadata for Paymos invoice pricing.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FiatCurrency {
    /// Three-letter ISO 4217 currency code.
    pub code: &'static str,
    /// Exact decimal minor units (`0`, `2`, or `3`).
    pub minor_units: u8,
}

/// Zero-decimal ISO 4217 fiat currencies (4).
pub const ZERO_DECIMAL_FIAT_CURRENCIES: [&str; 4] = ["JPY", "KRW", "VND", "CLP"];

/// Three-decimal ISO 4217 fiat currencies (2).
pub const THREE_DECIMAL_FIAT_CURRENCIES: [&str; 2] = ["BHD", "KWD"];

/// All 45 ISO 4217 fiat currencies supported for Paymos invoice pricing:
/// - `0` decimals (4): `JPY`, `KRW`, `VND`, `CLP`
/// - `3` decimals (2): `BHD`, `KWD`
/// - `2` decimals (39): remaining supported fiat currencies
pub const FIAT_CURRENCIES: [FiatCurrency; 45] = [
    FiatCurrency {
        code: "USD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "EUR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "GBP",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CHF",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CAD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "AUD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "NZD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "JPY",
        minor_units: 0,
    },
    FiatCurrency {
        code: "PLN",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CZK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "DKK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "SEK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "NOK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "HUF",
        minor_units: 2,
    },
    FiatCurrency {
        code: "RUB",
        minor_units: 2,
    },
    FiatCurrency {
        code: "UAH",
        minor_units: 2,
    },
    FiatCurrency {
        code: "GEL",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CNY",
        minor_units: 2,
    },
    FiatCurrency {
        code: "HKD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "KRW",
        minor_units: 0,
    },
    FiatCurrency {
        code: "INR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "IDR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "MYR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "PHP",
        minor_units: 2,
    },
    FiatCurrency {
        code: "THB",
        minor_units: 2,
    },
    FiatCurrency {
        code: "VND",
        minor_units: 0,
    },
    FiatCurrency {
        code: "PKR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "SGD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "BRL",
        minor_units: 2,
    },
    FiatCurrency {
        code: "MXN",
        minor_units: 2,
    },
    FiatCurrency {
        code: "ARS",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CLP",
        minor_units: 0,
    },
    FiatCurrency {
        code: "TRY",
        minor_units: 2,
    },
    FiatCurrency {
        code: "AED",
        minor_units: 2,
    },
    FiatCurrency {
        code: "ILS",
        minor_units: 2,
    },
    FiatCurrency {
        code: "NGN",
        minor_units: 2,
    },
    FiatCurrency {
        code: "ZAR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "BDT",
        minor_units: 2,
    },
    FiatCurrency {
        code: "BHD",
        minor_units: 3,
    },
    FiatCurrency {
        code: "BMD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "KWD",
        minor_units: 3,
    },
    FiatCurrency {
        code: "LKR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "MMK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "SAR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "TWD",
        minor_units: 2,
    },
];

/// Error returned when parsing an unrecognized canonical enum string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseCanonError {
    /// Expected canonical type name.
    pub kind: &'static str,
}

impl fmt::Display for ParseCanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown Paymos {} value", self.kind)
    }
}

impl std::error::Error for ParseCanonError {}

/// Broad UI/business category of an [`InvoiceStatus`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatusCategory {
    /// Invoice is still open (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`).
    Open,
    /// Invoice settled successfully (`paid`, `paid_over`).
    Settled,
    /// Invoice terminated without full settlement (`underpaid`, `expired`, `cancelled`).
    Failed,
}

impl InvoiceStatusCategory {
    /// Returns the snake-case category name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Settled => "settled",
            Self::Failed => "failed",
        }
    }
}

/// All 9 exact Paymos wire `InvoiceStatus` values.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatus {
    /// Invoice created; payer has not yet selected an asset and network.
    AwaitingClient,
    /// Asset and network selected; awaiting incoming on-chain transfer.
    AwaitingPayment,
    /// Incoming transfer observed on-chain; awaiting confirmations.
    Confirming,
    /// Partial transfer received; waiting for remainder before expiry.
    UnderpaidWaiting,
    /// Expected amount settled within configured tolerance.
    Paid,
    /// Settled above expected amount; full net amount credited.
    PaidOver,
    /// Expired with confirmed amount below tolerance.
    Underpaid,
    /// Invoice deadline elapsed without full settlement.
    Expired,
    /// Cancelled by merchant before payment confirmation.
    Cancelled,
}

impl InvoiceStatus {
    /// All 9 exact wire invoice statuses in lifecycle order.
    pub const ALL: [Self; 9] = [
        Self::AwaitingClient,
        Self::AwaitingPayment,
        Self::Confirming,
        Self::UnderpaidWaiting,
        Self::Paid,
        Self::PaidOver,
        Self::Underpaid,
        Self::Expired,
        Self::Cancelled,
    ];

    /// The 4 non-terminal (open) invoice statuses.
    pub const OPEN: [Self; 4] = [
        Self::AwaitingClient,
        Self::AwaitingPayment,
        Self::Confirming,
        Self::UnderpaidWaiting,
    ];

    /// The 5 terminal invoice statuses.
    pub const TERMINAL: [Self; 5] = [
        Self::Paid,
        Self::PaidOver,
        Self::Underpaid,
        Self::Expired,
        Self::Cancelled,
    ];

    /// Returns the exact snake-case Paymos wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingClient => "awaiting_client",
            Self::AwaitingPayment => "awaiting_payment",
            Self::Confirming => "confirming",
            Self::UnderpaidWaiting => "underpaid_waiting",
            Self::Paid => "paid",
            Self::PaidOver => "paid_over",
            Self::Underpaid => "underpaid",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// Returns a human-readable UI label for this status.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AwaitingClient => "Awaiting client",
            Self::AwaitingPayment => "Awaiting payment",
            Self::Confirming => "Confirming",
            Self::UnderpaidWaiting => "Underpaid (waiting)",
            Self::Paid => "Paid",
            Self::PaidOver => "Paid over",
            Self::Underpaid => "Underpaid",
            Self::Expired => "Expired",
            Self::Cancelled => "Cancelled",
        }
    }

    /// Returns `true` if this status is terminal (`paid`, `paid_over`, `underpaid`,
    /// `expired`, or `cancelled`) and MUST NEVER regress to an open status.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Paid | Self::PaidOver | Self::Underpaid | Self::Expired | Self::Cancelled
        )
    }

    /// Alias of [`Self::is_terminal`] matching the wire `is_final` field.
    #[must_use]
    pub const fn is_final(self) -> bool {
        self.is_terminal()
    }

    /// Returns `true` if the invoice settled in full (`paid` or `paid_over`).
    #[must_use]
    pub const fn is_settled(self) -> bool {
        matches!(self, Self::Paid | Self::PaidOver)
    }

    /// Returns `true` if the invoice is still open (non-terminal).
    #[must_use]
    pub const fn is_open(self) -> bool {
        !self.is_terminal()
    }

    /// Classifies this status into [`InvoiceStatusCategory`].
    #[must_use]
    pub const fn category(self) -> InvoiceStatusCategory {
        if self.is_settled() {
            InvoiceStatusCategory::Settled
        } else if self.is_terminal() {
            InvoiceStatusCategory::Failed
        } else {
            InvoiceStatusCategory::Open
        }
    }

    const fn open_rank(self) -> Option<u8> {
        match self {
            Self::AwaitingClient => Some(0),
            Self::AwaitingPayment => Some(1),
            Self::Confirming | Self::UnderpaidWaiting => Some(2),
            Self::Paid | Self::PaidOver | Self::Underpaid | Self::Expired | Self::Cancelled => None,
        }
    }

    /// Enforces monotonic invoice state progression so out-of-order updates or webhooks
    /// can NEVER regress a terminal invoice or roll an open invoice backward
    /// (for example `confirming -> awaiting_payment`).
    ///
    /// Same-status idempotent updates always return `true`.
    #[must_use]
    pub const fn can_transition(self, to: Self) -> bool {
        can_transition(self, to)
    }
}

/// Enforces monotonic Paymos [`InvoiceStatus`] transitions.
///
/// - Same-status transitions (`from == to`) are idempotent and return `true`.
/// - Terminal statuses (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) NEVER
///   transition to any different status.
/// - Open statuses may advance to any terminal status or to an open status with equal or
///   greater progression rank (`awaiting_client` (0) < `awaiting_payment` (1) <
///   `confirming` / `underpaid_waiting` (2)).
#[must_use]
pub const fn can_transition(from: InvoiceStatus, to: InvoiceStatus) -> bool {
    if from as u8 == to as u8 {
        return true;
    }
    if from.is_terminal() {
        return false;
    }
    if to.is_terminal() {
        return true;
    }
    match (from.open_rank(), to.open_rank()) {
        (Some(cur), Some(next)) => next >= cur,
        _ => false,
    }
}

impl fmt::Display for InvoiceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InvoiceStatus {
    type Err = ParseCanonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "awaiting_client" => Ok(Self::AwaitingClient),
            "awaiting_payment" => Ok(Self::AwaitingPayment),
            "confirming" => Ok(Self::Confirming),
            "underpaid_waiting" => Ok(Self::UnderpaidWaiting),
            "paid" => Ok(Self::Paid),
            "paid_over" => Ok(Self::PaidOver),
            "underpaid" => Ok(Self::Underpaid),
            "expired" => Ok(Self::Expired),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(ParseCanonError {
                kind: "InvoiceStatus",
            }),
        }
    }
}

/// All 18 canonical Paymos webhook event types (9 invoice + 6 withdrawal + 3 payment channel).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum WebhookEventType {
    /// `invoice.awaiting_payment`
    #[serde(rename = "invoice.awaiting_payment")]
    InvoiceAwaitingPayment,
    /// `invoice.confirming`
    #[serde(rename = "invoice.confirming")]
    InvoiceConfirming,
    /// `invoice.underpaid_waiting`
    #[serde(rename = "invoice.underpaid_waiting")]
    InvoiceUnderpaidWaiting,
    /// `invoice.paid`
    #[serde(rename = "invoice.paid")]
    InvoicePaid,
    /// `invoice.paid_over`
    #[serde(rename = "invoice.paid_over")]
    InvoicePaidOver,
    /// `invoice.underpaid`
    #[serde(rename = "invoice.underpaid")]
    InvoiceUnderpaid,
    /// `invoice.expired`
    #[serde(rename = "invoice.expired")]
    InvoiceExpired,
    /// `invoice.cancelled`
    #[serde(rename = "invoice.cancelled")]
    InvoiceCancelled,
    /// `invoice.paid_late`
    #[serde(rename = "invoice.paid_late")]
    InvoicePaidLate,
    /// `withdrawal.created`
    #[serde(rename = "withdrawal.created")]
    WithdrawalCreated,
    /// `withdrawal.processing`
    #[serde(rename = "withdrawal.processing")]
    WithdrawalProcessing,
    /// `withdrawal.completed`
    #[serde(rename = "withdrawal.completed")]
    WithdrawalCompleted,
    /// `withdrawal.failed`
    #[serde(rename = "withdrawal.failed")]
    WithdrawalFailed,
    /// `withdrawal.cancelled`
    #[serde(rename = "withdrawal.cancelled")]
    WithdrawalCancelled,
    /// `withdrawal.completion_rewound`
    #[serde(rename = "withdrawal.completion_rewound")]
    WithdrawalCompletionRewound,
    /// `payment_channel.deposit.confirming`
    #[serde(rename = "payment_channel.deposit.confirming")]
    PaymentChannelDepositConfirming,
    /// `payment_channel.deposit.reorged`
    #[serde(rename = "payment_channel.deposit.reorged")]
    PaymentChannelDepositReorged,
    /// `payment_channel.deposit.confirmed`
    #[serde(rename = "payment_channel.deposit.confirmed")]
    PaymentChannelDepositConfirmed,
}

impl WebhookEventType {
    /// All 18 canonical Paymos webhook event types.
    pub const ALL: [Self; 18] = [
        Self::InvoiceAwaitingPayment,
        Self::InvoiceConfirming,
        Self::InvoiceUnderpaidWaiting,
        Self::InvoicePaid,
        Self::InvoicePaidOver,
        Self::InvoiceUnderpaid,
        Self::InvoiceExpired,
        Self::InvoiceCancelled,
        Self::InvoicePaidLate,
        Self::WithdrawalCreated,
        Self::WithdrawalProcessing,
        Self::WithdrawalCompleted,
        Self::WithdrawalFailed,
        Self::WithdrawalCancelled,
        Self::WithdrawalCompletionRewound,
        Self::PaymentChannelDepositConfirming,
        Self::PaymentChannelDepositReorged,
        Self::PaymentChannelDepositConfirmed,
    ];

    /// Returns the exact dot-separated wire string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvoiceAwaitingPayment => "invoice.awaiting_payment",
            Self::InvoiceConfirming => "invoice.confirming",
            Self::InvoiceUnderpaidWaiting => "invoice.underpaid_waiting",
            Self::InvoicePaid => "invoice.paid",
            Self::InvoicePaidOver => "invoice.paid_over",
            Self::InvoiceUnderpaid => "invoice.underpaid",
            Self::InvoiceExpired => "invoice.expired",
            Self::InvoiceCancelled => "invoice.cancelled",
            Self::InvoicePaidLate => "invoice.paid_late",
            Self::WithdrawalCreated => "withdrawal.created",
            Self::WithdrawalProcessing => "withdrawal.processing",
            Self::WithdrawalCompleted => "withdrawal.completed",
            Self::WithdrawalFailed => "withdrawal.failed",
            Self::WithdrawalCancelled => "withdrawal.cancelled",
            Self::WithdrawalCompletionRewound => "withdrawal.completion_rewound",
            Self::PaymentChannelDepositConfirming => "payment_channel.deposit.confirming",
            Self::PaymentChannelDepositReorged => "payment_channel.deposit.reorged",
            Self::PaymentChannelDepositConfirmed => "payment_channel.deposit.confirmed",
        }
    }

    /// Maps status-transitioning invoice webhook events to their corresponding [`InvoiceStatus`].
    ///
    /// Note-only events (`invoice.paid_late`) and non-invoice events return `None`.
    #[must_use]
    pub const fn invoice_status(self) -> Option<InvoiceStatus> {
        match self {
            Self::InvoiceAwaitingPayment => Some(InvoiceStatus::AwaitingPayment),
            Self::InvoiceConfirming => Some(InvoiceStatus::Confirming),
            Self::InvoiceUnderpaidWaiting => Some(InvoiceStatus::UnderpaidWaiting),
            Self::InvoicePaid => Some(InvoiceStatus::Paid),
            Self::InvoicePaidOver => Some(InvoiceStatus::PaidOver),
            Self::InvoiceUnderpaid => Some(InvoiceStatus::Underpaid),
            Self::InvoiceExpired => Some(InvoiceStatus::Expired),
            Self::InvoiceCancelled => Some(InvoiceStatus::Cancelled),
            _ => None,
        }
    }
}

impl fmt::Display for WebhookEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookEventType {
    type Err = ParseCanonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "invoice.awaiting_payment" => Ok(Self::InvoiceAwaitingPayment),
            "invoice.confirming" => Ok(Self::InvoiceConfirming),
            "invoice.underpaid_waiting" => Ok(Self::InvoiceUnderpaidWaiting),
            "invoice.paid" => Ok(Self::InvoicePaid),
            "invoice.paid_over" => Ok(Self::InvoicePaidOver),
            "invoice.underpaid" => Ok(Self::InvoiceUnderpaid),
            "invoice.expired" => Ok(Self::InvoiceExpired),
            "invoice.cancelled" => Ok(Self::InvoiceCancelled),
            "invoice.paid_late" => Ok(Self::InvoicePaidLate),
            "withdrawal.created" => Ok(Self::WithdrawalCreated),
            "withdrawal.processing" => Ok(Self::WithdrawalProcessing),
            "withdrawal.completed" => Ok(Self::WithdrawalCompleted),
            "withdrawal.failed" => Ok(Self::WithdrawalFailed),
            "withdrawal.cancelled" => Ok(Self::WithdrawalCancelled),
            "withdrawal.completion_rewound" => Ok(Self::WithdrawalCompletionRewound),
            "payment_channel.deposit.confirming" => Ok(Self::PaymentChannelDepositConfirming),
            "payment_channel.deposit.reorged" => Ok(Self::PaymentChannelDepositReorged),
            "payment_channel.deposit.confirmed" => Ok(Self::PaymentChannelDepositConfirmed),
            _ => Err(ParseCanonError {
                kind: "WebhookEventType",
            }),
        }
    }
}

/// Errors returned by [`validate_amount_decimal`] and [`PaymosAmount::parse`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AmountError {
    /// Currency code is not one of the 50 supported Paymos currencies (45 ISO 4217 fiats + 5 crypto assets).
    UnsupportedCurrency,
    /// Amount string is empty, contains whitespace/control chars, or fails canonical fixed-decimal syntax.
    InvalidFormat(&'static str),
    /// Amount represents zero (`"0"`, `"0.00"`, etc.); Paymos invoice amounts must be strictly positive.
    ZeroAmount,
    /// Fractional precision exceeds the currency's canonical decimal scale.
    PrecisionExceeded {
        /// Currency code that was validated.
        currency: &'static str,
        /// Maximum permitted fractional decimal places for this currency.
        max_decimals: u8,
    },
}

impl AmountError {
    /// Returns a stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedCurrency => "unsupported_currency",
            Self::InvalidFormat(_) => "invalid_amount_format",
            Self::ZeroAmount => "zero_amount",
            Self::PrecisionExceeded { .. } => "amount_precision_exceeded",
        }
    }
}

impl fmt::Display for AmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedCurrency => f.write_str("unsupported Paymos currency code"),
            Self::InvalidFormat(msg) => f.write_str(msg),
            Self::ZeroAmount => f.write_str("amount must be strictly greater than zero"),
            Self::PrecisionExceeded {
                currency,
                max_decimals,
            } => write!(
                f,
                "currency {currency} permits at most {max_decimals} decimal places"
            ),
        }
    }
}

impl std::error::Error for AmountError {}

#[derive(Deserialize)]
struct RawPaymosAmount {
    amount: String,
    currency: String,
    #[serde(default)]
    decimals: Option<u8>,
    #[serde(default)]
    max_decimals: Option<u8>,
}

/// A validated, fixed-decimal Paymos monetary amount paired with a canonical currency code.
///
/// Amounts are stored strictly as validated decimal strings (never `f64`) to eliminate
/// binary floating-point rounding drift across 0-, 2-, 3-, and 6-decimal currencies.
/// Deserialization validates both the fixed-decimal amount/currency pair and any supplied
/// `decimals` / `max_decimals` fields fail-closed.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawPaymosAmount")]
pub struct PaymosAmount {
    amount: String,
    currency: String,
    decimals: u8,
    max_decimals: u8,
}

impl TryFrom<RawPaymosAmount> for PaymosAmount {
    type Error = AmountError;

    fn try_from(raw: RawPaymosAmount) -> Result<Self, Self::Error> {
        let validated = validate_amount_decimal(&raw.amount, &raw.currency)?;
        if let Some(d) = raw.decimals {
            if d != validated.decimals {
                return Err(AmountError::InvalidFormat(
                    "deserialized decimals does not match amount fractional precision",
                ));
            }
        }
        if let Some(m) = raw.max_decimals {
            if m != validated.max_decimals {
                return Err(AmountError::InvalidFormat(
                    "deserialized max_decimals does not match currency precision",
                ));
            }
        }
        Ok(validated)
    }
}

impl PaymosAmount {
    /// Parses and validates a fixed-decimal monetary string for a canonical Paymos currency.
    ///
    /// # Errors
    ///
    /// Returns [`AmountError`] if `currency` is unsupported or `amount` violates canonical
    /// positive fixed-decimal formatting or the currency's decimal precision.
    pub fn parse(amount: &str, currency: &str) -> Result<Self, AmountError> {
        validate_amount_decimal(amount, currency)
    }

    /// Returns the validated canonical decimal string (e.g. `"10.50"`, `"1000"`, `"0.125000"`).
    #[must_use]
    pub fn amount(&self) -> &str {
        &self.amount
    }

    /// Returns the canonical uppercase currency code (e.g. `"USD"`, `"USDT"`, `"XAUT"`).
    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }

    /// Returns the number of fractional decimal digits present in [`Self::amount`].
    #[must_use]
    pub const fn decimals(&self) -> u8 {
        self.decimals
    }

    /// Returns the maximum permitted decimal places for [`Self::currency`].
    #[must_use]
    pub const fn max_decimals(&self) -> u8 {
        self.max_decimals
    }

    /// Returns `true` if [`Self::currency`] is one of the 5 crypto settlement assets.
    #[must_use]
    pub fn is_crypto(&self) -> bool {
        is_crypto_asset(&self.currency)
    }

    /// Returns `true` if [`Self::currency`] is one of the 45 ISO 4217 fiat currencies.
    #[must_use]
    pub fn is_fiat(&self) -> bool {
        is_fiat_currency(&self.currency)
    }
}

impl fmt::Display for PaymosAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.amount, self.currency)
    }
}

/// Validates a canonical positive fixed-decimal monetary string (NEVER `f64`) against
/// all 45 ISO 4217 fiat currencies (`0`/`2`/`3` dp), 4 stablecoins (`2` dp), and
/// gold-backed `XAUT` (`6` dp).
///
/// Enforces:
/// - Exact canonical uppercase currency code without whitespace or control characters.
/// - No leading/trailing whitespace, no signs (`+`/`-`), no scientific notation,
///   no leading zeros (except `"0"` before `"."`), up to 20 integer digits, and strictly
///   positive value (at least one digit `1..=9`).
/// - Fractional digits `<= max_decimals` (`0` for `JPY`/`KRW`/`VND`/`CLP`, `3` for
///   `BHD`/`KWD`, `2` for remaining 39 fiats and 4 stablecoins, `6` for `XAUT`).
///
/// # Errors
///
/// Returns [`AmountError`] if the currency or decimal string is invalid.
pub fn validate_amount_decimal(amount: &str, currency: &str) -> Result<PaymosAmount, AmountError> {
    let (canonical_code, max_decimals) =
        canonical_currency_spec(currency).ok_or(AmountError::UnsupportedCurrency)?;

    if amount.is_empty() {
        return Err(AmountError::InvalidFormat("amount must not be empty"));
    }
    if amount.len() > 32 {
        return Err(AmountError::InvalidFormat(
            "amount exceeds maximum fixed-decimal length",
        ));
    }
    if !amount.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(AmountError::InvalidFormat(
            "amount must contain only ASCII digits and at most one decimal point",
        ));
    }

    let (int_part, frac_part) = match amount.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(AmountError::InvalidFormat(
                    "amount must contain at most one decimal point",
                ));
            }
            if f.is_empty() {
                return Err(AmountError::InvalidFormat(
                    "amount must not end with a trailing decimal point",
                ));
            }
            (i, Some(f))
        }
        None => (amount, None),
    };

    if int_part.is_empty() || int_part.len() > 20 {
        return Err(AmountError::InvalidFormat(
            "amount integer part must be 1 to 20 ASCII digits",
        ));
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return Err(AmountError::InvalidFormat(
            "amount must not contain leading zeros",
        ));
    }

    let decimals = if let Some(frac) = frac_part {
        if frac.len() > usize::from(max_decimals) {
            return Err(AmountError::PrecisionExceeded {
                currency: canonical_code,
                max_decimals,
            });
        }
        u8::try_from(frac.len()).map_err(|_| AmountError::PrecisionExceeded {
            currency: canonical_code,
            max_decimals,
        })?
    } else {
        0
    };

    let has_nonzero = amount.bytes().any(|b| (b'1'..=b'9').contains(&b));
    if !has_nonzero {
        return Err(AmountError::ZeroAmount);
    }

    Ok(PaymosAmount {
        amount: amount.to_owned(),
        currency: canonical_code.to_owned(),
        decimals,
        max_decimals,
    })
}

fn canonical_currency_spec(code: &str) -> Option<(&'static str, u8)> {
    if let Some(asset) = crypto_asset(code) {
        return Some((asset.code, asset.invoice_decimals));
    }
    FIAT_CURRENCIES
        .iter()
        .find(|f| f.code == code)
        .map(|f| (f.code, f.minor_units))
}

/// Returns `true` if `code` is one of the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`).
///
/// Gold-backed `XAUT` returns `false`.
#[must_use]
pub fn is_stablecoin(code: &str) -> bool {
    STABLECOINS.contains(&code)
}

/// Returns `true` if `code` is a supported gold-backed asset (`XAUT`).
#[must_use]
pub fn is_gold_backed_asset(code: &str) -> bool {
    GOLD_BACKED_ASSETS.contains(&code)
}

/// Returns `true` if `code` is any of the 5 supported Paymos crypto settlement assets.
#[must_use]
pub fn is_crypto_asset(code: &str) -> bool {
    crypto_asset(code).is_some()
}

/// Looks up canonical metadata for a supported Paymos crypto settlement asset.
#[must_use]
pub fn crypto_asset(code: &str) -> Option<CryptoAsset> {
    CRYPTO_ASSETS.iter().copied().find(|a| a.code == code)
}

/// Returns canonical invoice decimal places for a supported crypto asset
/// (`2` for stablecoins, `6` for gold-backed `XAUT`).
#[must_use]
pub fn asset_decimals(code: &str) -> Option<u8> {
    crypto_asset(code).map(|a| a.invoice_decimals)
}

/// Returns `true` if `code` is one of the 13 supported mainnet deposit networks.
#[must_use]
pub fn is_deposit_network(code: &str) -> bool {
    DEPOSIT_NETWORKS.contains(&code)
}

/// Returns `true` if `code` is one of the 11 withdrawal networks (`NEAR` and `SUI` excluded).
#[must_use]
pub fn is_withdrawal_network(code: &str) -> bool {
    WITHDRAWAL_NETWORKS.contains(&code)
}

/// Returns `true` if `code` is one of the 11 Payment Channel networks (`NEAR` and `SUI` excluded).
#[must_use]
pub fn is_payment_channel_network(code: &str) -> bool {
    PAYMENT_CHANNEL_NETWORKS.contains(&code)
}

/// Returns `true` if `code` is a deposit-only mainnet network (`NEAR` or `SUI`).
#[must_use]
pub fn is_deposit_only_network(code: &str) -> bool {
    DEPOSIT_ONLY_NETWORKS.contains(&code)
}

/// Looks up canonical metadata for a supported Paymos mainnet network.
#[must_use]
pub fn network_info(code: &str) -> Option<NetworkInfo> {
    NETWORKS.iter().copied().find(|n| n.code == code)
}

/// Returns `true` if `code` is one of the 45 supported ISO 4217 fiat currencies.
#[must_use]
pub fn is_fiat_currency(code: &str) -> bool {
    fiat_minor_units(code).is_some()
}

/// Returns exact minor-unit decimal places (`0`, `2`, or `3`) for a supported ISO 4217 fiat currency.
#[must_use]
pub fn fiat_minor_units(code: &str) -> Option<u8> {
    FIAT_CURRENCIES
        .iter()
        .find(|f| f.code == code)
        .map(|f| f.minor_units)
}

/// Returns `true` if `code` is any of the 50 supported Paymos invoice pricing currencies
/// (5 crypto assets or 45 ISO 4217 fiat currencies).
#[must_use]
pub fn is_supported_currency(code: &str) -> bool {
    currency_decimals(code).is_some()
}

/// Returns the canonical invoice decimal precision for any of the 50 supported Paymos
/// currencies (`0`, `2`, `3`, or `6`), or `None` for unsupported codes.
#[must_use]
pub fn currency_decimals(code: &str) -> Option<u8> {
    canonical_currency_spec(code).map(|(_, d)| d)
}

/// Maps a Paymos HTTP status code to its canonical error category from `contract.json`.
#[must_use]
pub const fn error_category_for_status(status: u16) -> Option<&'static str> {
    match status {
        400 => Some("validation"),
        401 => Some("authentication"),
        403 => Some("permission"),
        404 => Some("not_found"),
        409 => Some("conflict"),
        410 => Some("gone"),
        429 => Some("rate_limit"),
        500 => Some("server"),
        503 => Some("unavailable"),
        _ => None,
    }
}
