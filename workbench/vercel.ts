import { routes, type VercelConfig } from '@vercel/config/v1';

export const config: VercelConfig = {
  buildCommand: 'pnpm run build',
  outputDirectory: 'dist',
  headers: [
    routes.cacheControl('/assets/(.*)', {
      public: true,
      maxAge: '1 year',
      immutable: true,
    }),
  ],
  rewrites: [
    routes.rewrite('/(.*)', '/index.html'),
  ],
};

export default config;
