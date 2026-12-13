/**
 * Runtime stand-in so node tests can construct Durable Object subclasses.
 * Typecheck still uses `@cloudflare/workers-types` for `cloudflare:workers`.
 */
export class DurableObject<Env = unknown, Props = unknown> {
  protected ctx: DurableObjectState<Props>;
  protected env: Env;

  constructor(ctx: DurableObjectState<Props>, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }
}
