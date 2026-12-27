(()=>{const{P,R,C,G,pal,shadow,desk,key,clock}=A,p=pal.sand;
const coin=(x,y,r,c='#ffc27d')=>C(x,y,r,'#a4553f')+C(x-r*.08,y-r*.08,r*.94,c)+C(x-r*.08,y-r*.08,r*.68,'none',`stroke="#a4553f" stroke-width="${r*.12}"`)+R(x-r*.2,y-r*.44,r*.24,r*.72,'#a4553f',r*.06);
const tap=(x,y,s,run)=>G(x,y,s,R(-150,-34,150,44,'#8791a5',6)+P('M-10-46h70q46 0 46 50v26H62V14q0-14-16-14H-10z','#8791a5')+R(56,28,56,14,'#5f6d84',4)+R(14,-84,16,42,'#5f6d84')+R(-22,-100,88,18,'#ff5b36',9)+(run?[0,1,2,3].map(i=>coin(84,76+i*50,20)).join(''):''));
play({title:'Twenty minutes, ten chains',dek:'The keys of the safe have not been stolen. They did not need them.',
alt:'A tap in the wall that pours out coins. The pile of coins throws a horned shadow.',
who:{h:'short',hair:'#331c1e',top:'#2f7f80',skin:'#e8b898'},
scenes:[
{when:'Thursday 29 October, 19:30',h:'The right person, in the wrong place',alt:'A trading floor at dusk with a wall of screens.',nice:'saw the order from the wrong place',
p:['You work in the security of an exchange of cryptocurrency. Almost all the money is offline. A part, the hot wallet, is connected, so that customers can withdraw whenever they like.','Nobody can pay without going through the payment service. The service asks, and the wallet signs.'],
hint:'A hot wallet is one that is connected to the internet. The one that signs has the key, and nobody else can see it. Not even you.',
task:{type:'tap',q:'The service has worked thousands of times today. In which line is it not in its place?',rows:[
{t:'18:02',b:'The service pays 412 withdrawals',s:'from its container in production, as always',r:'svc-payout src=10.40.8.12 action=sign count=412',why:'It is its job, from its house. On a Thursday it is even a small number.'},
{t:'18:40',b:'The service refills the hot wallet',s:'automatic job, limit respected',r:'job=refill-hot src=10.40.8.12 cap=ok',why:'When the hot wallet goes down, an automatic job fills it. Remember it: it will matter later.'},
{t:'19:11',b:'The service asks for permission to change an instruction of the wallet',s:'from the network of the laptops',r:'svc-payout src=10.12.77.4 (corp-laptops) action=authorize',hit:1},
{t:'19:26',b:'A technician opens a session in the test container',s:'with a request, in the test environment',r:'exec pod=staging-pay-2 user=ops.lee ticket=88121',why:'It is in the test environment, and he wrote down why. It is what you want to see.'}],
won:'That one. The identity is correct. The place is not: a service does not go to work on the laptop of an engineer. It is the best warning that you will have, and it comes almost an hour before the money.',
after:film(3,3,'From the laptop to the service')},next:'Look at what was signed'},
{when:'Thursday 29 October, 20:04',h:'What it signed',alt:'A document on a desk with a pen, and a horned shadow.',nice:'read what the signature really says',
p:['The wallet has signed something at that time. It is not a payment. It is an instruction for itself.'],
body:lens([['What the wallet saw','<p>Signature request from: <b>payment service</b></p><p>Type: authorization</p><p>Amount: <b>0</b></p><p>Result: <mark>signed</mark></p>'],['What it means','<p>From now on, when anybody calls this wallet, it will do what <mark>this contract</mark> says.</p><p>The contract says: send everything to the one who calls.</p>']]),
hint:'On Ethereum, a wallet can sign an instruction that makes it behave like a program written by somebody else. It is called EIP-7702, and it has good uses.',
task:{type:'pick',q:'The amount was zero, so no control rang. What should you have looked at?',o:[
['The amount, with a lower limit.','Lower than zero there is nothing. The danger was not in the number.'],
['Who can give orders to the wallet from now on.','Yes. The controls counted money, and what changed hands was the obedience.',1],
['Whether the signature was false.','It was good. Nobody copied the key, nobody broke any encryption.']],
after:film(4,5,'The wallet changes boss')},next:'20:05'},
{when:'Thursday 29 October, 20:05',h:'Stop the money',alt:'A tap that pours coins and a clock.',nice:'stopped the money in the right order',
p:['Money is leaving through ten blockchains at once. In twenty minutes there will be nothing left. You have four calls to make.'],
task:{type:'order',q:'Tap them in order.',o:['Isolate the laptop of the engineer, and copy it','Stop the withdrawals, and the automatic job that refills the wallet','Call the companies that issue the coins, with the addresses in your hand','Look at whether other wallets obey a contract that is not yours'],ok:[1,2,3,0],
why:{0:'The laptop will still be there tomorrow. The money will not.',2:'It is urgent, and it is second. If the refill is still running, you are filling the bucket of the thief.',3:'You have to look at it soon, but first close the tap that is already open.'},
won:'That is it. First you stop pouring. Then you call those who can freeze what has already left, because that only works in the first minutes. Then you look for other holes. And at the end, the laptop.',
after:film(6,6)},next:'The day after'},
{when:'Friday 30 October, 10:00',h:'Can we open again?',alt:'A shop shutter half open in the morning light.',nice:'did not open too soon',
p:['The customers want their money, and the director wants to open. The laptop is in the laboratory. It is still not known how they got into it.'],
task:{type:'pick',q:'What has to have happened before you open?',o:[
['The keys of the laptop changed, and each wallet checked one by one.','You go slowly, and you are right. The company said later that it had found more points of entry than the first one.',1],
['It is enough to have isolated the laptop.','It is one end of the thread. If the service or another wallet still obeys somebody else, the first thing that you will do is fill it for them.'],
['Nothing. With each hour that we are closed, we lose more.','You had closed the tap. This is opening it again without having looked at the pipe.']]}}],
truth:[['The payment service, doing its work.','The first finding points to the laptop of an engineer. From there they reached the service that asks for the payments.','K2 finds a service that acts from a new place.','kql/k2'],
['An authorization of zero.','The wallet signed an instruction: from now on, obey this contract. Then the contract emptied it.','It was seen on the blockchain. No computer rule sees it.',''],
['A laptop like any other.','How it fell has not been published.','K1 looks for cloud keys that are gathered together, and then a trip outside.','kql/k1'],
['Wallets with a bit of money, days before.','At least a day and a half earlier, somebody had prepared the accounts for paying the fees, with money that is difficult to trace.','It is of use to those who investigate the blockchain.','']],
rule:'kql/k2',ruleP:'It is the best summary of the case: the right identity, in the wrong place, and something important within the hour.',
keep:['The right name in the wrong place is an alarm.','A signature of zero can cost more than a payment.','When money is leaving, first close the tap. The culprit will wait.'],
real:'the hour (20:05 UTC on 29 October 2026), the ten blockchains, the twenty minutes or so, the laptop of an engineer, the instruction that made the wallet obey another contract and the coins that were frozen. Binance lost between 5.8 and 6.4 billion dollars, depending on who counts.',
made:'your company, the four lines of the log, the hour of the warning and the four calls. In the real case it has not been published whether there was a warning before.'});
})();
