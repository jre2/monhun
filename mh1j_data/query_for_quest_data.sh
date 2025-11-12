jq -r '.townQuests[] as $group | $group.quests[] as $quest
  | [ $group.stars, $quest.name, $quest.hrp ]
  | @csv ' quests1.json
