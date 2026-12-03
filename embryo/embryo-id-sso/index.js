'use strict';
// Embryo ID sign-in for Embryo Publish (Ghost SSO adapter). 2026-12-02, Embryo-Zero. MIT like Ghost.
// Embryo ID sends the browser back to <admin>/ghost/?code=...&state=embryo-...; Ghost's backend runs this adapter
// on every admin request: it swaps the one-time code for the person's verified email, and an Embryo-Zero owner
// signs in as Ghost's Owner account. Settings: adapters["sso"]["embryo-id"] in config.production.json.
const fs = require('fs');
const {SSOBase} = require('/cluster/svc/opt/publish/node_modules/@tryghost/adapter-base-sso'); // absolute: the content folder has no node_modules

class EmbryoIdSSO extends SSOBase {
    constructor(config = {}) {
        super();
        this.issuer = (config.issuer || 'https://node2-server.tail30a1b3.ts.net/id').replace(/\/+$/, '');
        this.client = config.client || 'publish';
        this.secretFile = config.secretFile || '/cluster/svc/secrets/id-client-publish.secret';
        this.redirect = config.redirect;
    }

    async getRequestCredentials(req) {
        const q = req.query || {};
        if (typeof q.code === 'string' && typeof q.state === 'string' && q.state.startsWith('embryo-')) {
            return q.code;
        }
        return null;
    }

    async getIdentityFromCredentials(code) {
        const secret = fs.readFileSync(this.secretFile, 'utf8').trim();
        const body = new URLSearchParams({
            grant_type: 'authorization_code', code, redirect_uri: this.redirect,
            client_id: this.client, client_secret: secret
        });
        const t = await fetch(this.issuer + '/token', {method: 'POST', body,
            headers: {'Content-Type': 'application/x-www-form-urlencoded'}});
        if (!t.ok) {
            return null;
        }
        const tok = await t.json();
        const u = await fetch(this.issuer + '/userinfo', {headers: {Authorization: 'Bearer ' + tok.access_token}});
        if (!u.ok) {
            return null;
        }
        const info = await u.json();
        return {email: info.email, owner: Array.isArray(info.groups) && info.groups.includes('owner')};
    }

    async getUserForIdentity(identity) {
        if (!identity || !identity.email) {
            return null;
        }
        const user = await this.getUserByEmail(identity.email);
        if (user && user.status !== 'inactive' && user.status !== 'locked') {
            return user;
        }
        // Embryo-Zero owners are Ghost's Owner here (owner rule 2026-12-02).
        return identity.owner ? this.getOwnerUser() : null;
    }
}

module.exports = EmbryoIdSSO;
