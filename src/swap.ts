// Placeholder format: __handle__ where handle = lowercase letters, digits, underscores.
// Example: __github_api_token__ -> handle "github_api_token"
const PLACEHOLDER = /__([a-z][a-z0-9_]*?)__/g;

export function findHandles(input: string): string[] {
  return [...input.matchAll(PLACEHOLDER)].map((m) => m[1]);
}

export class UnknownPlaceholderError extends Error {
  handle: string;
  constructor(handle: string) {
    super(`unknown placeholder: ${handle}`);
    this.handle = handle;
  }
}

export type Resolve = (handle: string) => string | undefined;

// strict=true  -> a placeholder with no vault record throws (fail closed). Used for headers.
// strict=false -> unknown placeholder-looking text is left alone (e.g. "__init__" in a body).
export function swapText(input: string, resolve: Resolve, strict: boolean): { text: string; handles: string[] } {
  const handles: string[] = [];
  const text = input.replace(PLACEHOLDER, (m, handle: string) => {
    const v = resolve(handle);
    if (v === undefined) {
      if (strict) throw new UnknownPlaceholderError(handle);
      return m;
    }
    handles.push(handle);
    return v;
  });
  return { text, handles };
}
