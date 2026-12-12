// Local-only launcher. No wallet, public RPC URL, fork, or persistent chain state.
import {execFileSync, spawn} from 'node:child_process';
import {createRequire} from 'node:module';
import {JsonRpcProvider} from 'ethers';

const require = createRequire(import.meta.url);

/** Find the executable installed by npm's pinned optional platform package. */
function executable() {
  const arch = {x64:'amd64', arm64:'arm64'}[process.arch];
  if (!arch || !['darwin','linux','win32'].includes(process.platform) ||
      (process.platform === 'win32' && arch !== 'amd64')) {
    throw new Error('Unsupported Anvil platform: '+process.platform+'-'+process.arch);
  }
  const pkg = '@foundry-rs/anvil-'+process.platform+'-'+arch;
  try { return require.resolve(pkg+'/bin/anvil'+(process.platform==='win32'?'.exe':'')); }
  catch (cause) { throw new Error('Missing '+pkg+'; run npm ci --include=dev --include=optional --ignore-scripts.', {cause}); }
}

/** Start an isolated Prague node and report its localhost address only to ethers. */
export async function start() {
  const bin=executable(), chainId=31337;
  const version=execFileSync(bin,['--version'],{encoding:'utf8'}).split(/\r?\n/)[0];
  const child=spawn(bin, ['--host','127.0.0.1','--port','0','--chain-id',String(chainId),
    '--hardfork','prague','--timestamp','1700000000','--gas-limit','36000000'],
    {stdio:['ignore','pipe','pipe']});
  // Anvil's startup banner includes public test-account keys; never display or save it.
  child.stderr.resume();
  const kill=()=>{if(child.exitCode===null && !child.killed) child.kill();};
  const onInt=()=>{kill();process.exit(130);}, onTerm=()=>{kill();process.exit(143);};
  process.once('exit',kill); process.once('SIGINT',onInt); process.once('SIGTERM',onTerm);
  child.once('close',()=>{
    process.off('exit',kill); process.off('SIGINT',onInt); process.off('SIGTERM',onTerm);
  });
  try {
    const port=await new Promise((resolve,reject)=>{
      let tail='';
      const timeout=setTimeout(()=>finish(Error('Anvil startup timed out; localhost listening is required.')),15000);
      const onExit=code=>finish(Error('Anvil exited during startup (code '+code+'); verify localhost listening is allowed.'));
      const onError=e=>finish(e);
      const scan=b=>{
        tail=(tail+b.toString()).slice(-2048);
        const match=tail.match(/Listening on 127\.0\.0\.1:(\d+)\r?\n/);
        if(match) finish(null,Number(match[1]));
      };
      function finish(error,port) {
        clearTimeout(timeout);
        child.off('error',onError); child.off('exit',onExit); child.stdout.off('data',scan);
        tail=''; child.stdout.resume();
        if(error) reject(error); else resolve(port);
      }
      child.once('error',onError);child.once('exit',onExit);child.stdout.on('data',scan);
    });
    const provider=new JsonRpcProvider('http://127.0.0.1:'+port,chainId,{cacheTimeout:-1,batchMaxCount:1});
    provider.pollingInterval=50;
    return {provider,child,version};
  } catch(error){kill();throw error;}
}
