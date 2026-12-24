#!/bin/sh
# Two runs of one CI job on one runner, whose npm cache survives between
# runs (as many runners' do). Each run configures npm with airlockctl ci
# env, reports itself with ci begin, installs, and declares its lockfile
# with ci end (docs/ci.md). Run 1 installs airlock-fixture-hello; run 2
# adds airlock-fixture-unseen, and npm takes hello from its cache.
set -eu
export NPM_CONFIG_UPDATE_NOTIFIER=false AIRLOCK_ECOSYSTEM=npm
mkdir -p /work/app
cd /work/app

# job BUILD COMMIT: configure npm and report the start of run BUILD.
job() {
  build=$1 commit=$2
  echo "── run $build (commit $commit) ──"
  AIRLOCK_IDENTITY=$PROJECT~$build
  # shellcheck source=test/e2e/clients/airlock-env.sh
  . /clients/airlock-env.sh
  airlockctl ci begin --project "$PROJECT" --build "$build" --commit "$commit" --branch main \
    --pipeline-url "https://ci.example/$PROJECT/runs/$build"
}

job "$RUN1" 1111111
npm init -y >/dev/null
npm install --no-audit --no-fund airlock-fixture-hello@1.0.0
airlockctl ci end --project "$PROJECT" --build "$RUN1" package-lock.json

job "$RUN2" 2222222
rm -rf node_modules
npm install --prefer-offline --no-audit --no-fund airlock-fixture-unseen@1.0.0
airlockctl ci end --project "$PROJECT" --build "$RUN2" package-lock.json
echo "── package-lock.json ──"
node -e 'const l=require("./package-lock.json"); for (const [k,v] of Object.entries(l.packages)) if (k) console.log(k.replace("node_modules/",""), v.version)'
