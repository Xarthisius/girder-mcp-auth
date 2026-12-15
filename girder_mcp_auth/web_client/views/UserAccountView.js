import ConnectedAppsTabTemplate from '../templates/connectedAppsTab.pug';

import ConnectedAppsWidget from './ConnectedAppsWidget';

const $ = girder.$;
const router = girder.router;
const UserAccountView = girder.views.body.UserAccountView;
const { wrap } = girder.utilities.PluginUtils;

// A "Connected apps" tab on the account page, next to API keys. Only on your own account: the
// list is always the signed-in user's.
wrap(UserAccountView, 'render', function (render) {
    render.call(this);
    if (!this.isCurrentUser) {
        return this;
    }
    const tab = $(ConnectedAppsTabTemplate());
    this.$('.g-account-tabs').append(tab.filter('li'));
    this.$('.tab-content').append(tab.filter('.tab-pane'));

    const link = this.$('.g-account-tabs a[name="mcpclients"]');
    link.tab().on('shown.bs.tab', () => {
        this.tab = 'mcpclients';
        router.navigate(`useraccount/${this.model.id}/mcpclients`);
        if (!this.connectedAppsWidget) {
            this.connectedAppsWidget = new ConnectedAppsWidget({ parentView: this });
        }
        this.connectedAppsWidget.setElement(this.$('.g-mcp-auth-grants')).render();
    });
    if (this.tab === 'mcpclients') {
        link.tab('show');
    }
    return this;
});
