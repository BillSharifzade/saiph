//! Redacted prompts and answers, encrypted before they reach the store.

use crate::keys::Keys;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use object_store::{
    ObjectStore, ObjectStoreScheme, PutPayload, aws::AmazonS3Builder, local::LocalFileSystem,
    path::Path, prefix::PrefixStore,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Content {
    pub prompt: String,
    pub context: String,
    pub response: String,
}

pub struct ContentStore {
    store: Box<dyn ObjectStore>,
    keys: Arc<Keys>,
}

impl ContentStore {
    pub fn open(address: &str, keys: Arc<Keys>) -> Result<Self> {
        let url = Url::parse(address).context("content_store is not a valid address")?;
        let (scheme, prefix) = ObjectStoreScheme::parse(&url)?;
        let store: Box<dyn ObjectStore> = match scheme {
            ObjectStoreScheme::Local => {
                let dir = url
                    .to_file_path()
                    .ok()
                    .context("content_store needs an absolute path")?;
                std::fs::create_dir_all(&dir)?;
                Box::new(LocalFileSystem::new_with_prefix(dir)?.with_automatic_cleanup(true))
            }
            ObjectStoreScheme::AmazonS3 => {
                let s3 = AmazonS3Builder::from_env().with_url(address).build()?;
                Box::new(PrefixStore::new(s3, prefix))
            }
            other => anyhow::bail!("content_store does not support {other:?}"),
        };
        Ok(Self { store, keys })
    }

    pub async fn put(&self, id: Uuid, at: DateTime<Utc>, content: &Content) -> Result<String> {
        let key = format!("raw/{}/{id}", at.format("%Y/%m/%d"));
        let sealed = self
            .keys
            .content
            .seal(id.as_bytes(), &serde_json::to_vec(content)?);
        self.store
            .put(&Path::from(key.as_str()), PutPayload::from(sealed))
            .await
            .context("storing content")?;
        Ok(key)
    }

    pub async fn get(&self, id: Uuid, key: &str) -> Result<Content> {
        let sealed = self.store.get(&Path::from(key)).await?.bytes().await?;
        Ok(serde_json::from_slice(
            &self.keys.content.open(id.as_bytes(), &sealed)?,
        )?)
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        match self.store.delete(&Path::from(key)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e).context("deleting content"),
        }
    }
}
