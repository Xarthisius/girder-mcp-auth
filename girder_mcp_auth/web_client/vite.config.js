import { resolve } from 'path';

import { compileClient } from 'pug';
import { defineConfig } from 'vite';

// Compile .pug templates to functions, as Girder's own plugins do.
function pugPlugin() {
    return {
        name: 'pug',
        transform(src, id) {
            if (id.endsWith('.pug')) {
                return {
                    code: `${compileClient(src, { filename: id, compileDebug: false })}\nexport default template`,
                    map: null
                };
            }
        }
    };
}

// One UMD bundle, loaded by Girder's web app against the `girder` global (no import of core).
export default defineConfig({
    plugins: [pugPlugin()],
    build: {
        lib: {
            entry: resolve(import.meta.dirname, 'main.js'),
            name: 'GirderPluginMcpAuth',
            fileName: 'girder-plugin-mcp-auth',
            formats: ['umd']
        }
    }
});
