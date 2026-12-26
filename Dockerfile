FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
USER node
HEALTHCHECK --interval=30s --timeout=3s CMD node bin/launchcheck.mjs --help > /dev/null || exit 1
ENTRYPOINT ["node", "bin/launchcheck.mjs"]
