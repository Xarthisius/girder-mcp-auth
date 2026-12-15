import ConfigViewTemplate from '../templates/configView.pug';

const $ = girder.$;
const View = girder.views.View;
const events = girder.events;
const { restRequest } = girder.rest;
const PluginConfigBreadcrumbWidget = girder.views.widgets.PluginConfigBreadcrumbWidget;

const KEYS = [
    'mcp_auth.enabled',
    'mcp_auth.issuer',
    'mcp_auth.resource_servers',
    'mcp_auth.client_hosts',
    'mcp_auth.access_token_lifetime',
    'mcp_auth.refresh_token_lifetime',
    'mcp_auth.refresh_token_max_lifetime',
    'mcp_auth.dcr_enabled',
    'mcp_auth.dcr_max_clients',
    'mcp_auth.dcr_rate_limit',
    'mcp_auth.authorize_rate_limit',
    'mcp_auth.proxy_count',
    'mcp_auth.allow_data_own',
    'mcp_auth.allow_admins'
];

/** "<url> <name>" per line, both ways. */
function formatServers(servers) {
    return servers.map((s) => `${s.url} ${s.name}`).join('\n');
}

function parseServers(text) {
    return text.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => {
        const [url, ...name] = line.split(/\s+/);
        return { url, name: name.join(' ') };
    });
}

/**
 * The plugin's admin page: its settings, and any setup problem the server reports.
 */
const ConfigView = View.extend({
    events: {
        'submit #g-mcp-auth-settings-form'(event) {
            event.preventDefault();
            this.$('#g-mcp-auth-error-message').empty();
            // An empty or non-numeric field would go out as null, which Girder takes as "reset to
            // the default": refuse it here, before anything is saved.
            const blank = this.$('input[type="number"]').filter((i, el) => !Number.isInteger(Number(el.value)) || el.value.trim() === '');
            if (blank.length) {
                const label = this.$(`label[for="${blank.first().attr('id')}"]`).text();
                this.$('#g-mcp-auth-error-message').text(`${label} must be a whole number.`);
                return;
            }
            const number = (id) => Number(this.$(id).val());
            const checked = (id) => this.$(id).is(':checked');
            const refresh = { key: 'mcp_auth.refresh_token_lifetime', value: number('#g-mcp-auth-refresh-lifetime') };
            const refreshMax = { key: 'mcp_auth.refresh_token_max_lifetime', value: number('#g-mcp-auth-refresh-max-lifetime') };
            // Each is validated against the other's saved value, so a lifetime past the saved
            // maximum needs the new maximum saved first.
            const lifetimes = refresh.value > this.settings['mcp_auth.refresh_token_max_lifetime']
                ? [refreshMax, refresh] : [refresh, refreshMax];
            this._save([
                { key: 'mcp_auth.enabled', value: checked('#g-mcp-auth-enabled') },
                { key: 'mcp_auth.issuer', value: this.$('#g-mcp-auth-issuer').val().trim() },
                { key: 'mcp_auth.resource_servers', value: parseServers(this.$('#g-mcp-auth-resource-servers').val()) },
                { key: 'mcp_auth.client_hosts', value: this.$('#g-mcp-auth-client-hosts').val().split(/[\s,]+/).filter(Boolean) },
                { key: 'mcp_auth.access_token_lifetime', value: number('#g-mcp-auth-access-lifetime') },
                ...lifetimes,
                // Shown off while a client list closes DCR (D25); the saved choice is kept for when
                // the list is emptied.
                {
                    key: 'mcp_auth.dcr_enabled',
                    value: this.settings['mcp_auth.client_hosts'].length
                        ? this.settings['mcp_auth.dcr_enabled'] : checked('#g-mcp-auth-dcr-enabled')
                },
                { key: 'mcp_auth.dcr_max_clients', value: number('#g-mcp-auth-dcr-max-clients') },
                { key: 'mcp_auth.dcr_rate_limit', value: number('#g-mcp-auth-dcr-rate-limit') },
                { key: 'mcp_auth.authorize_rate_limit', value: number('#g-mcp-auth-authorize-rate-limit') },
                { key: 'mcp_auth.proxy_count', value: number('#g-mcp-auth-proxy-count') },
                { key: 'mcp_auth.allow_data_own', value: checked('#g-mcp-auth-allow-data-own') },
                { key: 'mcp_auth.allow_admins', value: checked('#g-mcp-auth-allow-admins') }
            ]);
        }
    },

    initialize() {
        this._load();
    },

    render() {
        this.$el.html(ConfigViewTemplate({
            settings: this.settings,
            servers: formatServers(this.settings['mcp_auth.resource_servers']),
            status: this.status
        }));
        new PluginConfigBreadcrumbWidget({
            pluginName: 'MCP Authorization',
            el: this.$('.g-config-breadcrumb-container'),
            parentView: this
        }).render();
        return this;
    },

    _load() {
        $.when(
            restRequest({ url: 'system/setting', data: { list: JSON.stringify(KEYS) } }),
            restRequest({ url: 'mcp_auth/status' })
        ).done(([settings], [status]) => {
            this.settings = settings;
            this.status = status;
            this.render();
        });
    },

    _save(settings) {
        restRequest({
            method: 'PUT',
            url: 'system/setting',
            data: { list: JSON.stringify(settings) },
            error: null
        }).done(() => {
            events.trigger('g:alert', { icon: 'ok', text: 'Settings saved.', type: 'success', timeout: 3000 });
            this._load(); // the server may have changed values (canonical URLs) and the status
        }).fail((resp) => {
            this.$('#g-mcp-auth-error-message').text(resp.responseJSON.message);
        });
    }
});

export default ConfigView;
