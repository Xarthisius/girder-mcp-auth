import ConfigView from './views/ConfigView';

const router = girder.router;
const events = girder.events;
const { exposePluginConfig } = girder.utilities.PluginUtils;

exposePluginConfig('mcp_auth', 'plugins/mcp_auth/config');

router.route('plugins/mcp_auth/config', 'mcpAuthConfig', function () {
    events.trigger('g:navigateTo', ConfigView);
});
