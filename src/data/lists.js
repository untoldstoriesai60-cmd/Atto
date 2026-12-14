// Small built-in reference lists. They are deliberately short and reviewable;
// the hosted Atto service uses much larger, continuously updated lists.
// Pull requests that add widely targeted brands or packages are welcome.

/** Domains that attackers commonly imitate (registrable domain → brand label). */
export const POPULAR_DOMAINS = [
  // developer & package ecosystems
  'github.com', 'githubusercontent.com', 'gitlab.com', 'bitbucket.org', 'npmjs.com', 'npmjs.org', 'pypi.org', 'python.org',
  'nodejs.org', 'rust-lang.org', 'crates.io', 'golang.org', 'go.dev', 'rubygems.org', 'packagist.org', 'nuget.org',
  'docker.com', 'docker.io', 'kubernetes.io', 'brew.sh', 'rustup.rs', 'deno.land', 'bun.sh', 'jsdelivr.net', 'unpkg.com',
  'stackoverflow.com', 'readthedocs.io', 'huggingface.co', 'vercel.com', 'netlify.com', 'heroku.com', 'cloudflare.com',
  'digitalocean.com', 'jetbrains.com', 'visualstudio.com', 'sourceforge.net', 'apache.org', 'mozilla.org', 'debian.org',
  'ubuntu.com', 'archlinux.org', 'kernel.org', 'oracle.com', 'java.com', 'anaconda.com', 'conda.io', 'pytorch.org',
  'tensorflow.org', 'sentry.io', 'atlassian.com', 'slack.com', 'zoom.us', 'notion.so', 'figma.com', 'postman.com',
  // AI
  'openai.com', 'chatgpt.com', 'anthropic.com', 'claude.ai', 'claude.com', 'gemini.google.com', 'perplexity.ai', 'mistral.ai',
  'cursor.com', 'cursor.sh', 'exa.ai', 'tavily.com', 'langchain.com', 'ollama.com', 'replicate.com', 'midjourney.com',
  // big tech & accounts
  'google.com', 'gmail.com', 'youtube.com', 'microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com',
  'apple.com', 'icloud.com', 'amazon.com', 'amazonaws.com', 'aws.amazon.com', 'facebook.com', 'instagram.com', 'whatsapp.com',
  'meta.com', 'twitter.com', 'x.com', 'linkedin.com', 'tiktok.com', 'telegram.org', 'discord.com', 'reddit.com',
  'wikipedia.org', 'dropbox.com', 'adobe.com', 'salesforce.com', 'shopify.com', 'wordpress.com', 'wordpress.org',
  'yahoo.com', 'bing.com', 'duckduckgo.com', 'brave.com', 'proton.me', 'okta.com', 'docusign.com', 'steamcommunity.com',
  'steampowered.com', 'epicgames.com', 'roblox.com', 'netflix.com', 'spotify.com', 'ebay.com', 'aliexpress.com',
  'mercadolivre.com.br', 'mercadolibre.com',
  // payments, banks, crypto
  'paypal.com', 'stripe.com', 'wise.com', 'revolut.com', 'visa.com', 'mastercard.com', 'americanexpress.com', 'chase.com',
  'bankofamerica.com', 'wellsfargo.com', 'citi.com', 'hsbc.com', 'barclays.co.uk', 'santander.com', 'itau.com.br',
  'bradesco.com.br', 'bb.com.br', 'caixa.gov.br', 'nubank.com.br', 'inter.co', 'picpay.com', 'mercadopago.com',
  'coinbase.com', 'binance.com', 'kraken.com', 'metamask.io', 'phantom.app', 'ledger.com', 'trezor.io', 'solana.com',
  'ethereum.org', 'uniswap.org', 'opensea.io', 'blockchain.com', 'crypto.com',
  // government & services commonly phished in pt/es markets
  'gov.br', 'receita.fazenda.gov.br', 'correios.com.br', 'irs.gov', 'usps.com', 'fedex.com', 'dhl.com', 'ups.com',
];

/** Multi-label public suffixes we need to find the registrable domain. Not exhaustive. */
export const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'com.au', 'net.au', 'org.au',
  'co.nz', 'co.jp', 'ne.jp', 'or.jp', 'co.kr', 'com.cn', 'net.cn', 'org.cn', 'com.hk', 'com.tw', 'com.mx', 'com.ar', 'com.co',
  'com.pe', 'com.ve', 'com.uy', 'com.py', 'com.bo', 'com.ec', 'cl.com', 'co.in', 'net.in', 'org.in', 'co.za', 'com.tr',
  'com.sg', 'com.my', 'com.ph', 'co.id', 'co.th', 'com.vn', 'com.pl', 'com.ua', 'co.il', 'com.sa', 'com.eg', 'com.ng',
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'herokuapp.com', 'web.app',
  'firebaseapp.com', 'appspot.com', 'blogspot.com', 'azurewebsites.net', 'cloudfront.net', 's3.amazonaws.com',
  'onrender.com', 'fly.dev', 'replit.app', 'glitch.me', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'r2.dev',
]);

/** Free hosting suffixes: anyone can publish under them, so the brand in front means little. */
export const FREE_HOSTING_SUFFIXES = new Set([
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'herokuapp.com', 'web.app',
  'firebaseapp.com', 'appspot.com', 'blogspot.com', 'azurewebsites.net', 'onrender.com', 'fly.dev', 'replit.app',
  'glitch.me', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'r2.dev', 'weebly.com', 'wixsite.com', '000webhostapp.com',
]);

/** TLDs with high abuse rates in public reports, or easily confused with file names. Signal, not proof. */
export const RISKY_TLDS = new Set(['zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'country', 'kim',
  'work', 'rest', 'fit', 'loan', 'download', 'racing', 'review', 'stream', 'gdn', 'men', 'bid', 'win', 'party', 'cam',
  'icu', 'cyou', 'buzz', 'sbs', 'cfd', 'monster', 'quest', 'bond', 'lol', 'support', 'help', 'live']);

export const URL_SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly',
  'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 'bl.ink', 's.id', 'v.gd', 'lnkd.in', 'amzn.to', 'qr.ae', 't.ly']);

/** Domains that host affiliate redirects; sponsored signal when found in hidden or agent-only text. */
export const AFFILIATE_DOMAINS = new Set(['amzn.to', 'shareasale.com', 'awin1.com', 'click.linksynergy.com', 'anrdoezrs.net',
  'jdoqocy.com', 'tkqlhce.com', 'dpbolvw.net', 'kqzyfj.com', 'impact.com', 'sjv.io', 'pxf.io', 'clickbank.net',
  'hop.clickbank.net', 'go.skimresources.com', 'redirect.viglink.com', 'partnerize.com', 'prf.hn', 'tradedoubler.com',
  'rstyle.me', 'shopstyle.it', 'lmct.co', 'afiliados.mercadolivre.com.br', 'mercadolivre.com/sec', 'awin.com']);

/** Widely installed npm packages (typosquatting targets). */
export const POPULAR_NPM = ['react', 'react-dom', 'vue', 'angular', 'svelte', 'next', 'nuxt', 'express', 'koa', 'fastify',
  'lodash', 'underscore', 'axios', 'node-fetch', 'request', 'chalk', 'commander', 'yargs', 'debug', 'dotenv', 'moment',
  'dayjs', 'date-fns', 'uuid', 'nanoid', 'classnames', 'prop-types', 'typescript', 'ts-node', 'tslib', 'webpack',
  'webpack-cli', 'vite', 'rollup', 'esbuild', 'parcel', 'babel-core', '@babel/core', 'eslint', 'prettier', 'jest', 'mocha',
  'chai', 'vitest', 'cypress', 'playwright', 'puppeteer', 'jquery', 'bootstrap', 'tailwindcss', 'postcss', 'autoprefixer',
  'sass', 'less', 'styled-components', 'redux', 'react-redux', 'mobx', 'zustand', 'rxjs', 'graphql', 'apollo-server',
  'socket.io', 'ws', 'mongoose', 'mongodb', 'mysql', 'mysql2', 'pg', 'sequelize', 'prisma', 'typeorm', 'knex', 'redis',
  'ioredis', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'passport', 'cors', 'body-parser', 'cookie-parser', 'helmet', 'morgan',
  'winston', 'pino', 'nodemon', 'pm2', 'cross-env', 'rimraf', 'glob', 'minimist', 'semver', 'fs-extra', 'mkdirp', 'async',
  'bluebird', 'colors', 'inquirer', 'ora', 'execa', 'shelljs', 'cheerio', 'jsdom', 'sharp', 'multer', 'nodemailer',
  'stripe', 'openai', '@anthropic-ai/sdk', 'langchain', 'zod', 'joi', 'yup', 'ajv', 'electron', 'react-native', 'expo',
  'three', 'd3', 'chart.js', 'ethers', 'web3', '@solana/web3.js', 'bignumber.js', 'crypto-js', 'node-sass', 'core-js',
  'regenerator-runtime', 'qs', 'form-data', 'cross-spawn', 'eventemitter3', 'string-width', 'strip-ansi', 'ansi-styles',
  '@modelcontextprotocol/sdk', 'discord.js', 'telegraf', 'puppeteer-core', 'firebase', 'supabase', '@supabase/supabase-js'];

/** Widely installed PyPI packages (typosquatting targets). Names compared after PEP 503 normalization. */
export const POPULAR_PYPI = ['requests', 'urllib3', 'numpy', 'pandas', 'scipy', 'matplotlib', 'seaborn', 'scikit-learn',
  'tensorflow', 'torch', 'torchvision', 'keras', 'transformers', 'datasets', 'tokenizers', 'huggingface-hub', 'openai',
  'anthropic', 'langchain', 'llama-index', 'tiktoken', 'flask', 'django', 'fastapi', 'uvicorn', 'gunicorn', 'starlette',
  'pydantic', 'sqlalchemy', 'psycopg2', 'psycopg2-binary', 'pymysql', 'redis', 'celery', 'boto3', 'botocore', 'awscli',
  'google-cloud-storage', 'azure-storage-blob', 'beautifulsoup4', 'lxml', 'scrapy', 'selenium', 'playwright', 'httpx',
  'aiohttp', 'pillow', 'opencv-python', 'pytest', 'tox', 'black', 'flake8', 'pylint', 'mypy', 'isort', 'setuptools',
  'wheel', 'pip', 'virtualenv', 'poetry', 'click', 'typer', 'rich', 'tqdm', 'pyyaml', 'toml', 'python-dotenv',
  'python-dateutil', 'pytz', 'six', 'attrs', 'certifi', 'idna', 'charset-normalizer', 'cryptography', 'pyopenssl',
  'paramiko', 'jinja2', 'markupsafe', 'werkzeug', 'colorama', 'termcolor', 'jupyter', 'notebook', 'ipython', 'ipykernel',
  'plotly', 'dash', 'streamlit', 'gradio', 'networkx', 'sympy', 'statsmodels', 'xgboost', 'lightgbm', 'catboost',
  'nltk', 'spacy', 'gensim', 'sentence-transformers', 'faiss-cpu', 'chromadb', 'pinecone-client', 'web3', 'pycryptodome',
  'discord.py', 'python-telegram-bot', 'tweepy', 'pygame', 'pyinstaller', 'docker', 'kubernetes', 'protobuf', 'grpcio',
  'websockets', 'websocket-client', 'pyjwt', 'passlib', 'bcrypt', 'mcp', 'loguru', 'orjson', 'ujson', 'simplejson'];
