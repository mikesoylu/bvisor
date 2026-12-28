// Model an editor changing one buffer while keeping its language service alive.
const assert = require('node:assert/strict');
const ts = require('/typescript/typescript.js');

const options = { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, strict: true };
const main = '/project/main.ts';
const modules = Array.from({ length: 64 }, (_, i) => 'model' + i);
const imports = modules.map(name => `import { ${name} } from './${name}';`).join('\n');
let version = 0;
let buffer;
const service = ts.createLanguageService({
    getCompilationSettings: () => options,
    getCurrentDirectory: () => '/project',
    getDefaultLibFileName: ts.getDefaultLibFilePath,
    getScriptFileNames: () => [main],
    getScriptVersion: path => path === main ? String(version) : '0',
    getScriptSnapshot(path) {
        const text = path === main ? buffer : ts.sys.readFile(path);
        return text === undefined ? undefined : ts.ScriptSnapshot.fromString(text);
    },
    readFile: ts.sys.readFile,
    fileExists: ts.sys.fileExists,
    directoryExists: ts.sys.directoryExists,
});

for (const name of modules) {
    buffer = imports + '\n' + name + '.';
    version++;
    const result = service.getCompletionsAtPosition(main, buffer.length, {});
    assert.ok(result?.isMemberCompletion);
    // A stale reply from the previous buffer would have a different property.
    assert.deepEqual(result.entries.map(entry => entry.name).sort(), ['id', 'name', 'value_' + name]);
}
service.dispose();
console.log(version + ' completions');
