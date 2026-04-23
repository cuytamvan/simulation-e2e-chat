FROM oven/bun:1 AS deps

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

FROM oven/bun:1 AS runner

WORKDIR /app
ENV NODE_ENV=production

COPY --from=deps /app/node_modules ./node_modules
COPY index.ts package.json tsconfig.json ./
COPY public ./public

EXPOSE 3000

USER bun
CMD ["bun", "run", "index.ts"]
