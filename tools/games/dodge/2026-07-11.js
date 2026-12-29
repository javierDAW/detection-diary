const step=(km,n,d,x)=>({n,d,e:{JumpDistanceM:km*1000,ImpliedSpeedKn:km*60/1.852},...x});
dodgeCase({f:'sigma/ais_position',h:'Could you move a ship without anybody noticing?',
p:'Now you have the false signal. You want the Astrid to believe that she is 40 kilometres from where she is.',
say:'a ship moves more than 5 kilometres between two messages, at more than 120 knots. There is one message each minute. Move the slider.',
base:{MsgType:1},
slide:[step(40,'40 km in one minute','She arrives at once.',{no:'No ship can do that.'}),step(20,'20 km each minute','She arrives in 2 minutes.',{no:'No ship can do that.'}),step(10,'10 km each minute','She arrives in 4 minutes.',{no:'It is still a plane.'}),
step(5,'5 km each minute','She arrives in 8 minutes. That is 162 knots.',{won:'She goes at 162 knots, faster than any cargo ship in the world, and the alarm says nothing. Each jump on its own was too short for the rule.'}),
step(.6,'600 metres each minute','She arrives in a little more than an hour. That is 19 knots.',{won:'She goes at 19 knots, like a normal ship. There is no jump and no strange speed. Whoever has patience gets past a limit.',still:'Our new rule does not see this either, and no rule that looks only at this signal will. You need a second source, such as the radar.'})],
won:'',now:'We found this hole while making this challenge. The rule now looks at jumps of one kilometre, and it sees this.',still:''});
