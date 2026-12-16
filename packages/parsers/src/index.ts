export { packageJsonAdapter, ROOT_COMPONENT_ID } from "./adapters/package-json.js";
export { packageLockAdapter } from "./adapters/package-lock.js";
export { InputError, NodeFileReader, type NodeFileReaderOptions } from "./file-reader.js";
export { collectInventory, defaultAdapters, type Inventory } from "./inventory.js";
export type { InputAdapter, ParseResult, ParserInput } from "./types.js";
