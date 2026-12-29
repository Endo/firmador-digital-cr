use thiserror::Error;

#[derive(Debug, Error)]
pub enum FirmaError {
    #[error("PKCS#11 middleware not found. Checked: {0}")]
    MiddlewareNotFound(String),

    #[error("No smart card reader with an inserted card was found")]
    NoCardFound,

    #[error("No Costa Rica Firma Digital signing certificate (nonRepudiation / FIRMA) found on card")]
    NoSigningCertificate,

    #[error("Smart card PIN is incorrect (WARNING: Costa Rica cards lock after 3 failed attempts)")]
    IncorrectPin,

    #[error("Smart card PIN is locked (PUK required)")]
    PinLocked,

    #[error("PKCS#11 error: {0}")]
    Pkcs11(String),

    #[error("Certificate parsing error: {0}")]
    Certificate(String),

    #[error("PDF signing error: {0}")]
    PdfSign(#[from] underskrift::PdfSignError),

    #[error("PDF core error: {0}")]
    PdfCore(#[from] underskrift::error::CoreError),

    #[error("TSA timestamp error: {0}")]
    Tsa(String),

    #[error("XML / XAdES error: {0}")]
    Xml(String),

    #[error("Container (OOXML / ODF / ASiC-E) error: {0}")]
    Container(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, FirmaError>;
