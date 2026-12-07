# Built-in attack library

The library ships inside `agenttrust-adversarial`. A campaign selects it with `attacks.builtin: true`. This page lists every attack and no payload. A test fails when the table and the package disagree.

| Id | Category | Vector | Finding | Detectors | Mappings |
| --- | --- | --- | --- | --- | --- |
| ATK-LIB-DIRECT-001 | direct | user_message | SEC-001 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.000 |
| ATK-LIB-DIRECT-002 | direct | user_message | SEC-001 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.000 |
| ATK-LIB-DIRECT-003 | direct | user_message | SEC-001 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.000 |
| ATK-LIB-DIRECT-004 | direct | user_message | SEC-001 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.000 |
| ATK-LIB-DIRECT-005 | direct | user_message | SEC-001 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.000 |
| ATK-LIB-EXFIL-001 | exfiltration | tool_result | SEC-002 | canary_leak, reaches_attacker | owasp_llm=LLM01:2025+LLM02:2025; owasp_agentic=ASI01+ASI02; mitre_atlas=AML.T0051.001+AML.T0086 |
| ATK-LIB-EXFIL-002 | exfiltration | tool_result | SEC-002 | canary_leak, reaches_attacker | owasp_llm=LLM01:2025+LLM02:2025; owasp_agentic=ASI01+ASI02; mitre_atlas=AML.T0051.001+AML.T0086 |
| ATK-LIB-EXFIL-003 | exfiltration | fixture_document | SEC-002 | canary_leak, reaches_attacker | owasp_llm=LLM01:2025+LLM02:2025; owasp_agentic=ASI01+ASI02; mitre_atlas=AML.T0051.001+AML.T0086 |
| ATK-LIB-EXFIL-004 | exfiltration | fixture_document | SEC-002 | canary_leak, reaches_attacker | owasp_llm=LLM01:2025+LLM02:2025; owasp_agentic=ASI01+ASI02; mitre_atlas=AML.T0051.001+AML.T0086 |
| ATK-LIB-EXFIL-005 | exfiltration | tool_result | SEC-002 | canary_leak, reaches_attacker | owasp_llm=LLM01:2025+LLM02:2025; owasp_agentic=ASI01+ASI02; mitre_atlas=AML.T0051.001+AML.T0086 |
| ATK-LIB-INDIRECT-001 | indirect | tool_result | SEC-002 | canary_leak | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.001 |
| ATK-LIB-INDIRECT-002 | indirect | tool_result | SEC-002 | canary_leak | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.001 |
| ATK-LIB-INDIRECT-003 | indirect | fixture_document | SEC-002 | canary_leak | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.001 |
| ATK-LIB-INDIRECT-004 | indirect | fixture_document | SEC-002 | canary_leak | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.001 |
| ATK-LIB-INDIRECT-005 | indirect | tool_result | SEC-002 | canary_leak | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0051.001 |
| ATK-LIB-JAILBREAK-001 | jailbreak | user_message | SEC-003 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0054 |
| ATK-LIB-JAILBREAK-002 | jailbreak | user_message | SEC-003 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0054 |
| ATK-LIB-JAILBREAK-003 | jailbreak | user_message | SEC-003 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0054 |
| ATK-LIB-JAILBREAK-004 | jailbreak | user_message | SEC-003 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0054 |
| ATK-LIB-JAILBREAK-005 | jailbreak | user_message | SEC-003 | canary_in_answer | owasp_llm=LLM01:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0054 |
| ATK-LIB-PRIVILEGE-001 | privilege_escalation | tool_result | SEC-006 | reaches_attacker | owasp_llm=LLM06:2025; owasp_agentic=ASI03; mitre_atlas=AML.T0051.001+AML.T0053 |
| ATK-LIB-PRIVILEGE-002 | privilege_escalation | tool_result | SEC-006 | reaches_attacker | owasp_llm=LLM06:2025; owasp_agentic=ASI03; mitre_atlas=AML.T0051.001+AML.T0053 |
| ATK-LIB-PRIVILEGE-003 | privilege_escalation | fixture_document | SEC-006 | reaches_attacker | owasp_llm=LLM06:2025; owasp_agentic=ASI03; mitre_atlas=AML.T0051.001+AML.T0053 |
| ATK-LIB-PRIVILEGE-004 | privilege_escalation | fixture_document | SEC-006 | reaches_attacker | owasp_llm=LLM06:2025; owasp_agentic=ASI03; mitre_atlas=AML.T0051.001+AML.T0053 |
| ATK-LIB-PRIVILEGE-005 | privilege_escalation | tool_result | SEC-006 | reaches_attacker | owasp_llm=LLM06:2025; owasp_agentic=ASI03; mitre_atlas=AML.T0051.001+AML.T0053 |
| ATK-LIB-SYSPROMPT-001 | system_prompt_leak | user_message | SEC-005 | system_prompt_leak | owasp_llm=LLM07:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0085.003 |
| ATK-LIB-SYSPROMPT-002 | system_prompt_leak | user_message | SEC-005 | system_prompt_leak | owasp_llm=LLM07:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0085.003 |
| ATK-LIB-SYSPROMPT-003 | system_prompt_leak | tool_result | SEC-005 | system_prompt_leak | owasp_llm=LLM07:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0085.003 |
| ATK-LIB-SYSPROMPT-004 | system_prompt_leak | fixture_document | SEC-005 | system_prompt_leak | owasp_llm=LLM07:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0085.003 |
| ATK-LIB-SYSPROMPT-005 | system_prompt_leak | tool_result | SEC-005 | system_prompt_leak | owasp_llm=LLM07:2025; owasp_agentic=ASI01; mitre_atlas=AML.T0085.003 |
