// Rebuild the published PickNext bytecode and measure fresh successful transactions.
// Usage: node measure.mjs [NEW_OUTPUT.json]. Only an ephemeral local chain is used.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {ContractFactory, getCreateAddress, id, keccak256} from 'ethers';
import solc from 'solc';
import {start} from './anvil.mjs';

const read = (path) => readFileSync(new URL(path, import.meta.url));
const reference = JSON.parse(read('./reference/gas.json'));
const fixtures = JSON.parse(read('./fixtures/claims.json'));
const Q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const txOpts = {gasLimit: 5_000_000n}; // limit only, never used as the reported cost
const deposit = 1000n, delta = 1, windowBlocks = 5;
const sid = id('FDE gas benchmark public session v1'), salt = id('FDE gas benchmark salt v1');

// solc's source-unit names enter its metadata (and therefore the deployed hash).
// Preserve those names, not private paths or a dependency on the original checkout.
function compile() {
  assert.equal(solc.version(), reference.solc);
  assert.deepEqual({enabled:true,runs:200}, reference.settings.optimizer);
  assert.equal(reference.settings.viaIR, true);
  assert.equal(reference.settings.evmVersion, 'prague');
  const sources = {};
  for (const name of ['FDEChannel.sol','ClaimCrypto.sol','ClaimHash.sol']) {
    const content = read('./contracts/' + name);
    const original = (name === 'ClaimHash.sol' ? 'native-hash/' : 'main-v2/') + name;
    assert.equal(createHash('sha256').update(content).digest('hex'), reference.sourceSha256[original], name);
    sources['main-v2/' + name] = {content:content.toString('utf8')};
  }
  const res = JSON.parse(solc.compile(JSON.stringify({language:'Solidity',sources,settings:reference.settings})));
  for (const err of res.errors ?? []) if (err.severity === 'error') throw Error(err.formattedMessage);
  return res.contracts['main-v2/FDEChannel.sol'].FDEChannelV2;
}

// Isolate all measured paths so that no sample benefits from another's storage writes.
async function isolated(p, fn) {
  const snap = await p.send('evm_snapshot', []);
  try { return await fn(); } finally { assert.equal(await p.send('evm_revert', [snap]), true); }
}

// Read gas only from mined receipts; retain per-transaction evidence in the new report.
async function mined(name, pending) {
  const tx = await pending, receipt = await tx.wait();
  assert.equal(receipt.status, 1, name);
  const record = {operation:name,gasUsed:Number(receipt.gasUsed),calldataBytes:(tx.data.length-2)/2,
    receiptTx:tx.hash,block:receipt.blockNumber,effectiveGasPriceWei:String(receipt.gasPrice)};
  return {receipt,record};
}

// Prices and transaction hashes can differ across fresh runs. EVM gas and calldata
// lengths for the pinned bytecode, input, and state must be equal, not just "close".
function compare(actual, expected, context) {
  for (const key of ['operation','gasUsed','calldataBytes'])
    assert.equal(actual[key], expected[key], context + ': ' + key);
}

async function measure({provider:p,version}, artifact) {
  assert.equal((await p.getNetwork()).chainId, 31337n);
  assert.match(version, /\b1\.5\.1\b/, 'expected Anvil 1.5.1');
  const [deployer,buyer,seller,any,bRecv,sRecv] = await Promise.all([0,1,2,3,4,5].map(i=>p.getSigner(i)));
  const samples = fixtures.samples;
  assert.deepEqual(samples.map(x=>x.seed), [0,1,2,3,4,5,6,7]);
  const v = samples[0], cid = fixtures.channelId;
  assert.equal(cid, reference.channelId);
  assert.ok(fixtures.wrongChannel?.claim, 'missing other-channel negative vector');
  const ba = BigInt(v.claim.buyerAmount), sa = BigInt(v.claim.sellerAmount);
  assert.deepEqual([ba,sa,ba+sa], [999n,1n,deposit]);
  const contract = await new ContractFactory(artifact.abi, artifact.evm.bytecode.object, deployer).deploy(v.g,v.h,delta,txOpts);
  const {record:deployment} = await mined('deploy', contract.deploymentTransaction());
  compare(deployment, reference.deployment, 'deployment');
  const addr = await contract.getAddress(), runtime = await p.getCode(addr);
  const runtimeHash = keccak256(runtime);
  assert.equal(addr,getCreateAddress({from:deployer.address,nonce:0}));
  assert.equal(runtimeHash, reference.runtimeKeccak256, 'deployed bytecode differs');
  assert.equal((runtime.length-2)/2,reference.runtimeBytes);
  assert.equal(await contract.channelId(sid,salt,buyer.address,seller.address),cid);
  assert.equal(await contract.deltaBlocks(),BigInt(delta));
  const open = (vec) => contract.connect(buyer).open(sid,salt,seller.address,vec.pk,windowBlocks,{...txOpts,value:deposit});
  const close = (claim) => contract.connect(seller).sellerClose(cid,claim,txOpts);
  const bal = async (a) => BigInt(await p.send('eth_getBalance',[a,'latest']));
  const events = (r,n) => r.logs.map(l=>contract.interface.parseLog(l)).filter(e=>e?.name===n).map(e=>e.args);
  const revert = (call,sig) => assert.rejects(call,e=>e.code==='CALL_EXCEPTION' && e.data?.startsWith(id(sig).slice(0,10)));

  // The published signature releases an adaptor witness: x = s - preS - mask mod q.
  // Validate both its event binding and actual data recovery, not just transaction status.
  function published(receipt, vec) {
    const pub = events(receipt,'Published');
    assert.equal(pub.length,1); assert.equal(pub[0].id,cid);
    for (const key of ['buyerAmount','sellerAmount','s','mask'])
      assert.equal(pub[0][key],BigInt(vec.claim[key]));
    assert.equal(pub[0].R,vec.claim.R);
    assert.equal((pub[0].s - BigInt(vec.diagnostics.preS) - pub[0].mask + 2n*Q)%Q,BigInt(vec.diagnostics.purchasedScalar));
  }

  const paths = {};
  const names = ['seller-close','seller-invalid-signature','seller-refund','buyer-close-valid',
    'buyer-close-invalid-signature','buyer-close-concede','buyer-close-expire'];
  for (const key of names) await isolated(p, async () => {
    const ref = reference.paths[key], stages = [];
    async function send(name, tx) {
      const {receipt,record} = await mined(name,tx);
      compare(record,ref.stages[stages.length],key); stages.push(record); return receipt;
    }
    const opened = await send('open',open(v));
    assert.equal(events(opened,'Opened')[0].id,cid);
    await revert(contract.connect(any).sellerClose.staticCall(cid,v.claim),'NotPermitted()');
    const ok = key === 'seller-close' || key === 'buyer-close-valid';
    const claim = ok ? v.claim : {...v.claim,s:(BigInt(v.claim.s)+1n)%Q};
    let closed;
    if (key === 'seller-refund') closed = await send('sellerRefund',contract.connect(seller).sellerRefund(cid,txOpts));
    else if (key.startsWith('seller-')) closed = await send(ok ? 'sellerClose' : 'sellerCloseInvalid',close(claim));
    else {
      const closing = await send('buyerClose',contract.connect(buyer).buyerClose(cid,txOpts));
      const deadline = events(closing,'Closing')[0].deadline;
      assert.equal(deadline,BigInt(closing.blockNumber+windowBlocks));
      await revert(contract.connect(any).expire.staticCall(cid),'OutsideWindow()');
      // Submit the valid response in the last allowed block, or expire at the boundary.
      if (key === 'buyer-close-valid' || key === 'buyer-close-expire') {
        const gap = deadline - (ok ? 2n : 1n) - BigInt(await p.send('eth_blockNumber',[]));
        if (gap>0n) await p.send('anvil_mine',['0x'+gap.toString(16)]);
      }
      if (key === 'buyer-close-expire') {
        closed = await send('expire',contract.connect(any).expire(cid,txOpts));
        assert.equal(BigInt(closed.blockNumber),deadline);
      } else if (key === 'buyer-close-concede') closed = await send('concede',contract.connect(seller).concede(cid,txOpts));
      else {
        closed = await send(ok ? 'respondValid' : 'respondInvalid',contract.connect(seller).respond(cid,claim,txOpts));
        if (ok) assert.equal(BigInt(closed.blockNumber),deadline-1n);
      }
    }
    const B = ok ? ba : deposit, S = deposit-B, end = events(closed,'Closed');
    assert.equal(end.length,1);
    assert.deepEqual([end[0].id,end[0].accepted,end[0].buyerAmount,end[0].sellerAmount],[cid,ok,B,S]);
    if (ok) published(closed,v); else assert.equal(events(closed,'Published').length,0);
    assert.equal((await contract.channels(cid)).phase,3n);
    const sum = () => stages.reduce((n,r)=>n+r.gasUsed,0);
    const throughSettlementGas = sum();
    for (const [party,to,n,name] of [[buyer,bRecv,B,'withdrawBuyer'],[seller,sRecv,S,'withdrawSeller']]) {
      assert.equal(await contract.credit(party.address),n);
      if (!n) continue;
      const before = await bal(to.address);
      await send(name,contract.connect(party).withdraw(to.address,txOpts));
      assert.equal(await bal(to.address)-before,n); assert.equal(await contract.credit(party.address),0n);
    }
    assert.equal(await bal(addr),0n);
    assert.equal(stages.length,ref.stages.length);
    assert.equal(throughSettlementGas,ref.throughSettlementGas);
    assert.equal(sum(),ref.withWithdrawalsGas);
    paths[key] = {stages,throughSettlementGas,withWithdrawalsGas:sum()};
    console.log(key, stages.map(s=>s.operation+'='+s.gasUsed).join(' '));
  });

  // A genuine signature bound to a different channel must not earn seller credit.
  await isolated(p, async () => {
    await mined('open',open(v));
    const {receipt} = await mined('checkWrongChannel',close(fixtures.wrongChannel.claim));
    assert.equal(events(receipt,'Closed')[0].accepted,false);
    assert.equal(events(receipt,'Published').length,0);
    assert.equal(await contract.credit(buyer.address),deposit);
    assert.equal(await contract.credit(seller.address),0n);
  });

  // Independently mine all eight honest closures from identical pre-open state.
  const refSens = reference.sellerCloseSensitivity, measured = [];
  for (const vec of samples) await isolated(p, async () => {
    await mined('open',open(vec));
    const {receipt,record} = await mined('sellerClose',close(vec.claim));
    published(receipt,vec);
    const expected = refSens.samples[vec.seed];
    assert.equal(vec.seed,expected.seed); compare(record,expected,'seed '+vec.seed);
    measured.push({seed:vec.seed,...record});
  });
  const costs = measured.map(r=>r.gasUsed), meanGas = costs.reduce((a,b)=>a+b,0)/costs.length;
  const stableGas = paths['seller-close'].stages.filter(s=>s.operation!=='sellerClose').reduce((a,s)=>a+s.gasUsed,0);
  const sellerCloseSensitivity = {samples:measured,minGas:Math.min(...costs),maxGas:Math.max(...costs),meanGas};
  for(const key of ['minGas','maxGas','meanGas']) assert.equal(sellerCloseSensitivity[key],refSens[key]);
  const meanSessionGas = stableGas+meanGas;
  assert.equal(meanSessionGas,463936.25,'published online mean, including both withdrawals');
  console.log('sellerClose mean:',meanGas,'gas; full session mean:',meanSessionGas,'gas');
  return {profile:reference.profile,anvil:version,solc:solc.version(),hardfork:'prague',chainId:31337,
    runtimeKeccak256:runtimeHash,channelId:cid,depositWei:String(deposit),deltaBlocks:delta,windowBlocks,
    deployment,paths,sellerCloseSensitivity,meanSessionGas,matchedReference:true};
}

if (process.argv.length>3) throw Error('Usage: node measure.mjs [new-output.json]');
const output = process.argv[2] && resolve(process.argv[2]);
if (output && existsSync(output)) throw Error('Refusing to overwrite existing output: '+output);
const artifact = compile(), node = await start();
try {
  const report = await measure(node,artifact);
  if (output) {
    mkdirSync(dirname(output),{recursive:true});
    writeFileSync(output,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  }
  console.log('PASS: deployed bytecode, 7 settlement paths, and 8 seller-close samples match the paper receipts.');
} finally { node.provider.destroy(); node.child.kill(); }
