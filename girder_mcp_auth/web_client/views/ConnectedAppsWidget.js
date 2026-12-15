import ConnectedAppsTemplate from '../templates/connectedApps.pug';

const $ = girder.$;
const View = girder.views.View;
const events = girder.events;
const { restRequest } = girder.rest;
const { confirm } = girder.dialog;
const { formatDate, DATE_MINUTE } = girder.misc;

/**
 * The MCP clients connected to the current user's account, each with a Disconnect button.
 */
const ConnectedAppsWidget = View.extend({
    events: {
        'click .g-mcp-auth-disconnect'(event) {
            const grant = this.grants.find((g) => g._id === $(event.currentTarget).attr('data-id'));
            confirm({
                text: `Disconnect ${grant.clientName || grant.clientId}? It loses access to ` +
                    `${grant.resourceName} within a minute, and has to ask you again to reconnect.`,
                yesText: 'Disconnect',
                confirmCallback: () => {
                    restRequest({ url: `mcp_auth/grants/${grant._id}`, method: 'DELETE' }).done(() => {
                        events.trigger('g:alert', {
                            icon: 'ok', text: 'App disconnected.', type: 'success', timeout: 3000
                        });
                        this.render();
                    });
                }
            });
        }
    },

    render() {
        restRequest({ url: 'mcp_auth/grants' }).done((grants) => {
            this.grants = grants;
            this.$el.html(ConnectedAppsTemplate({ grants, formatDate, DATE_MINUTE }));
        });
        return this;
    }
});

export default ConnectedAppsWidget;
