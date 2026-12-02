import assert from 'node:assert/strict';
import { test } from 'node:test';
import { classifyRuleDuplicateKey } from '../src/services/automation-rule.service.js';

const message = (index: string) =>
  `E11000 duplicate key error collection: automation_test_db.automation_rules index: ${index} dup key: { }`;

test('E11000 on the module definition index is a duplicate definition', () => {
  assert.equal(
    classifyRuleDuplicateKey({
      message: message('automation_rule_current_module_definition_unique'),
    }),
    'DEFINITION',
  );
  assert.equal(
    classifyRuleDuplicateKey({ message: 'E11000', keyPattern: { moduleId: 1, definitionHash: 1 } }),
    'DEFINITION',
  );
});

test('E11000 on successor, family or version indexes means the rule was already superseded', () => {
  for (const index of [
    'automation_rule_successor_unique',
    'automation_rule_current_family_unique',
    'automation_rule_family_definition_version_unique',
  ]) {
    assert.equal(classifyRuleDuplicateKey({ message: message(index) }), 'SUCCESSOR', index);
  }
  assert.equal(
    classifyRuleDuplicateKey({ message: 'E11000', keyPattern: { supersedesRuleId: 1 } }),
    'SUCCESSOR',
  );
  assert.equal(
    classifyRuleDuplicateKey({
      message: 'E11000',
      keyPattern: { ruleFamilyId: 1, definitionVersion: 1 },
    }),
    'SUCCESSOR',
  );
});

test('an unrecognized duplicate key is never disguised', () => {
  assert.equal(classifyRuleDuplicateKey({ message: message('some_other_index') }), 'UNKNOWN');
  assert.equal(classifyRuleDuplicateKey({ keyPattern: { _id: 1 } }), 'UNKNOWN');
  assert.equal(classifyRuleDuplicateKey({}), 'UNKNOWN');
});
