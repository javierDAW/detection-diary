(()=>{const{R,pal,shadow,desk,door}=A,p=pal.dusk;
const books=(x,y,w,s)=>{const r=A.rnd(s*91+5);let h='',X=x;const c=['#7a2f52','#2f6f73','#c33a2a','#4a3358','#d99a5b','#47204f'];while(X<x+w-10){const W=10+r()*14,H=44+r()*26;h+=R(X.toFixed(0),(y-H).toFixed(0),W.toFixed(0),H.toFixed(0),c[Math.floor(r()*6)],1);X+=W+1}return h+R(x-8,y,w+16,9,'#4a2838')};
play({title:'There is no virus here',dek:'A law firm, a kind voice on the phone and a visitor with a badge. Your antivirus has nothing to say.',
alt:'The entrance of a law firm at night. A briefcase stands on the floor, lit from behind, and its shadow has horns.',
who:{h:'long',hair:'#c9a06a',top:'#7a2f52'},
scenes:[
{when:'Tuesday 6 October, 09:40',h:'An invoice for nothing',alt:'A lawyer\'s desk with a letter, books and a telephone.',nice:'did not call the number of the invoice',
p:['You look after the computers of a law firm. Clara, one of the partners, has received a PDF: the renewal of a subscription for 489 dollars. Nobody has bought it.','The PDF has no links and no viruses. It only has a telephone number, "to cancel".'],
task:{type:'pick',q:'Clara asks you: shall I call?',o:[
['Yes, and cancel it. It costs nothing.','That is what the message wants. Whoever calls has already decided that the other side is real. It was her idea, or so she believes.'],
['No. Look at the bank first, and at whether that company exists on its own page.','There is no charge, and the company does not know that number. You ask Clara to delete it. But the same PDF has reached eleven more people.',1],
['Open the PDF in the laboratory.','It will come out clean, because it is. The trap is not inside the file. It is at the other end of the line.']],
after:film(1,1)},next:'Too late'},
{when:'Tuesday 6 October, 11:15',h:'A very patient voice',alt:'A telephone off the hook and a soft light.',nice:'heard the sentence that matters',
p:['One of the eleven had already called. Her name is Olga, and she remembers the conversation well, because "he was charming".'],
task:{type:'tap',q:'In which sentence did the fraud really happen?',rows:[
{t:'Him',b:'"Good morning, how can I help you?"',s:'',why:'So far, it is a call like any other. Olga could still have hung up without losing anything.'},
{t:'Him',b:'"I see the charge. Do not worry, we can cancel it today."',s:'',why:'It relieves her, and prepares the ground. But he still has nothing.'},
{t:'Him',b:'"To send you the form, open this support page and read me the code."',s:'',hit:1},
{t:'Him',b:'"Leave the computer on while I process it. It can take half an hour."',s:'',why:'By then he was already inside. This sentence is to buy time.'}],
won:'There. She opened the door herself, with a tool that thousands of companies use. From that moment on, nobody had to break anything.',
after:film(2,3,'What he did in that half an hour')},next:'Look at her computer'},
{when:'Tuesday 6 October, 11:50',h:'Nothing but good programs',alt:'A monitor with folders that fly to a cloud.',nice:'saw the program that did not belong to the profession',
p:['The antivirus has not found anything. You look at what has been opened on that computer since the call.'],
hint:'rclone is a free program to copy folders to the cloud. Technicians use it for backups.',
task:{type:'tap',q:'All the programs are legitimate. Which one is not from a lawyer?',rows:[
{t:'11:16',b:'Browser, on the support page',s:'opened by Olga',r:'chrome.exe -> support portal',why:'It is how it started. But a browser on the computer of a lawyer is normal.'},
{t:'11:18',b:'Remote support tool',s:'first time on this computer in three months',r:'first_seen=11:18 signed=yes parent=chrome.exe',why:'Very good clue. It is the first time in months. But there is one line that tells you what they came for.'},
{t:'11:24',b:'rclone, copying "Clients 2026" to Google Drive',s:'opened by the support tool',r:'rclone copy "S:\\Clients 2026" gd: --max-age 3y<br>parent=remote support',hit:1},
{t:'11:31',b:'Word, with a contract',s:'opened by Olga, who went on working',r:'winword.exe contract_41.docx parent=explorer.exe',why:'Olga was working while they took the folder. She did not notice anything.'}],
won:'That one. It is a good program, and it is doing exactly what it is for. What is wrong is who asked for it, where the folder goes and whose computer it is.'},next:'The doorbell rings'},
{when:'Thursday 8 October, 10:05',h:'A man with a badge',alt:'A visitor in a cap at the reception desk, with a briefcase.',nice:'stopped the visitor at the door',
p:['You have cut the access, and changed the passwords. Two days later, reception calls you. There is a man here. He says that he comes from IT, to finish what was left on Olga\'s computer. He has a badge and a USB drive.'],
task:{type:'pick',q:'What do you tell reception?',o:[
['Let him up, he must be from the supplier.','He would have sat down in front of the computer, in front of everybody, and nobody would have asked him anything. According to the chats that were leaked, they had people for this.'],
['Nobody from IT comes without an appointment. Ask for his name, do not let him in, and I am coming down.','When you arrive, he is no longer there. The camera has recorded his face, and you have a name that will be false. But the USB drive has gone out as it came in.',1],
['Ask him to leave the USB drive at reception.','Nobody goes up, which is good. But a strange USB drive at reception ends up plugged in out of curiosity.']],
after:film(5,6,'When the phone is not enough')},next:'Open the letter'},
{when:'Friday 9 October, 08:30',h:'The letter',alt:'An envelope on a doormat.',nice:'knew that there was nothing to decrypt',
p:['"We have the documents of your clients. If you do not pay, we will publish them." There is a sample: three contracts. They are real.'],
task:{type:'pick',q:'A partner asks: "How long will it take you to recover the files?"',o:[
['With the backups, one day.','The files are where they were. They have not been encrypted, and nothing is missing. The backup does not solve this.'],
['There is nothing to recover. We have to tell the clients.','It is the difficult answer, and the good one. They took a copy, and you cannot make them forget it. The clients have the right to know, and the firm has the duty to tell them.',1],
['It depends on whether we pay.','Paying buys a promise. In the leaked chats you can see what they say about their victims.']]}}],
truth:[['An invoice without a virus.','It was only there to make you call.','K4 looks for senders who mix your name with "IT".','kql/k4'],
['A support session.','They used tools that everybody knows. They do not encrypt: they copy, and threaten.','K1 finds the first remote tool on the computer of an important person.','kql/k1'],
['A program for backups.','rclone and WinSCP took the folders.','Sigma 03 sees rclone copying to the outside.','sigma/03'],
['A visitor.','In some cases they sent somebody to the office, to take the files on a USB drive.','K2 joins the drive with what was started from it.','kql/k2']],
rule:'kql/k1',ruleP:'It looks at three months of history. Partners and directors do not usually try support tools.',
keep:['The most dangerous call is the one that you make yourself.','If all the programs are good, look at who opened them.','The reception desk is also part of your security.'],
real:'the method of Silent Ransom Group: the invoice with a number, the voice, the known tools, the copies with rclone or WinSCP, the people who visit offices and the threat to publish. It is known in detail because 5,692 of their own messages were leaked in October 2026.',
made:'the firm, Clara, Olga, the visitor, the sentences of the call and the hours.'});
})();
