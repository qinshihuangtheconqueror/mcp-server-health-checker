FROM apify/actor-node:22

COPY package*.json ./
RUN npm --quiet set progress=false \
    && npm install --omit=dev --omit=optional --no-audit --no-fund \
    && echo "Installed NPM packages:" && (npm list --omit=dev --all || true)

COPY . ./

CMD ["node", "--import", "tsx", "src/main.ts"]
