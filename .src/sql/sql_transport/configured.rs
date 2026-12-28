//! A SQL Location built from its settings: what every SQL Location
//! declares ([`super::super::declared`]), and what its technology's own
//! settings make of its wire ([`Wire::configured`]).

use xcore::settings::{Read, Settings};

use super::SqlTransport;
use crate::configured::{Configured, TimeoutKept};
use crate::error::Result;
use crate::node::NodeStart;
use crate::presenting::Presenting;
use crate::sql::declared::{QUERY, USER};
use crate::sql::wire::Wire;
use crate::sql::{Column, accept};

impl<W: Wire> Configured for SqlTransport<W> {
    /// The wire's, [`Wire::FRAMES`].
    const FRAMES: &'static [crate::Frame] = W::FRAMES;

    /// The wire's, [`Wire::OWN`].
    const OWN: &'static [crate::Form] = W::OWN;

    /// The password the identity it is handed holds, for the user it
    /// names, and the client certificate, each read at each login.
    fn presenting(mut self, presenting: Presenting) -> Result<Self> {
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// The address is the server's host and port: where a Location
    /// connects.
    const SETTINGS: &'static Settings = W::SETTINGS;

    /// The wire's, [`Wire::SCHEMES`].
    const SCHEMES: &'static [&'static str] = W::SCHEMES;

    /// The password is the secret the Location names, never a setting.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let wire = W::default().configured(settings)?;
        let mut transport = Self::new(
            address,
            settings.text(W::DATABASE),
            settings.text(USER.name),
        )
        .with_wire(wire)
        .holding(Column::configured(settings)?);
        if let Some(query) = settings.optional_text(QUERY.name) {
            transport = transport.with_query(query);
        }
        if let Some(statement) = accept::configured(settings)? {
            transport = transport.with_accept(statement);
        }
        Ok(transport)
    }

    /// The wire's, [`Wire::on_node`].
    fn on_node(mut self, _node: &NodeStart) -> Result<Self> {
        self.wire = self.wire.on_node()?;
        Ok(self)
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn TimeoutKept> {
        Some(&mut self.timeout)
    }
}
