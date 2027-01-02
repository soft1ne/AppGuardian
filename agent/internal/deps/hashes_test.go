package deps

// Valeurs écrites par Composer 2 lui-même.
var composerHashes = map[string]string{
	`{"name":"a/b","require":{"php":">=8.1","twig/twig":"^3.0"},"extra":{"é":"\u2028 <a href=\"x\">&'","n":[1,2.5,true,null,{}]}}`: "981d40bf92fbb7d80e73cf8383a93cf6",
	`{"require":{},"config":{"platform":{"php":"8.2.0"},"sort-packages":true},"scripts":{"x":"y"}}`:                                "d798fe6610ee6cb7be53badc29d274a1",
	`{"minimum-stability":"stable","prefer-stable":true,"conflict":{"z/z":"*","a/a":"1"},"description":"SYNTHETIC"}`:               "cb2dbc1f6ad80fa10040dd3ee655c46d",
	`{"extra":{"emoji":"😀","big":1.0,"path":"a/b\\c","empty":""}}`:                                                                 "692f5cbd6c030b89bdaab06e2fcce188",
}
