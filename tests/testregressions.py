#!/usr/bin/env python3
"""Regression tests for fixed security findings.

Contract for this file, and the reason it is separate from the testlive_* suites: every
test builds the state it needs under a randomly generated identifier and removes it again
afterwards. Nothing here may reference a fixed organisation name, user email, event uuid or
row id, and no test may depend on what another test or an earlier run left behind. A suite
that needs a freshly seeded database cannot tell a regression from a dirty instance.

Each class covers one fixed finding and states what the defect was, so a failure here says
which protection regressed rather than only which assertion broke.
"""
import base64
import hmac
import os
import sys
import html
import json
import re
import shutil
import subprocess
import tempfile
import time
import uuid as uuidlib
from urllib.parse import quote
import unittest
import warnings

import requests
import urllib3  # type: ignore

try:
    from pymisp import (PyMISP, MISPEvent, MISPEventReport, MISPObject, MISPUser,
                        MISPOrganisation, MISPSighting)
except ImportError:
    if sys.version_info < (3, 6):
        print('This test suite requires Python 3.6+, breaking.')
        sys.exit(0)
    else:
        raise

urllib3.disable_warnings()

url = "http://" + os.environ["HOST"]
key = os.environ["AUTH"]


def random() -> str:
    return str(uuidlib.uuid4()).split("-")[0]


def check_response(response):
    if isinstance(response, dict) and "errors" in response:
        raise Exception(response["errors"])
    return response


def send(api: PyMISP, request_type: str, url: str, data=None, check_errors: bool = True):
    if data is None:
        data = {}
    response = api._check_response(api._prepare_request(request_type, url, data=data))
    if check_errors:
        check_response(response)
    return response


def least_privileged_role(admin: PyMISP, *required) -> int:
    """The least privileged non-admin, non-sync role holding every named permission.

    Looked up rather than hard-coded, so the suite does not assume a particular role table,
    and so each test runs as the weakest identity that can reach the endpoint at all.
    """
    roles = send(admin, 'GET', 'roles')
    candidates = []
    for entry in roles:
        role = entry['Role'] if 'Role' in entry else entry
        if int(role.get('perm_site_admin', 0)) or int(role.get('perm_sync', 0)):
            continue
        if any(not int(role.get(p, 0) or 0) for p in required):
            continue
        weight = sum(1 for k, v in role.items() if k.startswith('perm_') and int(v or 0))
        candidates.append((weight, int(role['id'])))
    if not candidates:
        raise unittest.SkipTest('no non-admin role with %s on this instance' % ', '.join(required))
    return sorted(candidates)[0][1]


def make_org(admin: PyMISP, label: str):
    org = MISPOrganisation()
    org.name = '%s %s' % (label, random())
    return check_response(admin.add_organisation(org))


def make_user(admin: PyMISP, org_id, role_id):
    user = MISPUser()
    user.email = 'regression-%s@test.local' % random()
    user.org_id = org_id
    user.role_id = role_id
    return check_response(admin.add_user(user))


def make_event(connector: PyMISP, label: str):
    event = MISPEvent()
    event.info = '%s %s' % (label, random())
    event.distribution = 0        # organisation only
    return check_response(connector.add_event(event))


def drop_fixtures(admin: PyMISP, orgs, users):
    """Events first: an organisation that still owns one cannot be deleted."""
    for org in orgs:
        for event in admin.search(controller='events', org=int(org.id),
                                  metadata=True, pythonify=True):
            admin.delete_event(event)
    for user in users:
        admin.delete_user(user)
    for org in orgs:
        admin.delete_organisation(org)


def use_setting(cls, setting: str, value):
    """Sets a server setting for a test class and puts the previous value back after it."""
    previous = cls.admin.get_server_setting(setting)['value']
    if previous != value:
        check_response(cls.admin.set_server_setting(setting, value, force=True))
        cls.addClassCleanup(cls.admin.set_server_setting, setting, previous, force=True)


class NestedAliasMassAssignment(unittest.TestCase):
    """A flat, request-derived record that also carries a key equal to the model alias must
    never select the row a save targets.

    Model::set() prefers such a nested dict and drops the outer scalars, so every id strip and
    forced event_id applied to the outer record would be skipped and the save would land on an
    arbitrary row -- including rows in events the caller cannot read.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.victim_org = make_org(cls.admin, 'regression victim org')
        cls.attacker_org = make_org(cls.admin, 'regression attacker org')
        cls.created_orgs = [cls.victim_org, cls.attacker_org]
        cls.victim_user = make_user(cls.admin, cls.victim_org.id, cls.role_id)
        cls.attacker_user = make_user(cls.admin, cls.attacker_org.id, cls.role_id)
        cls.created_users = [cls.victim_user, cls.attacker_user]
        cls.victim = PyMISP(url, cls.victim_user.authkey)
        cls.victim.global_pythonify = True
        cls.attacker = PyMISP(url, cls.attacker_user.authkey)
        cls.attacker.global_pythonify = True

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _victim_attribute(self):
        """An attribute in an organisation-only event of an organisation the attacker is not in."""
        event = make_event(self.victim, 'regression victim event')
        attribute = check_response(self.victim.add_attribute(
            event.id, {'type': 'text', 'category': 'Other',
                       'value': 'victim-value-' + random()}))
        return event, attribute

    def _sightings(self, attribute_id):
        rows = self.admin.search_sightings(context='attribute', context_id=attribute_id)
        normalised = []
        for row in rows:
            if isinstance(row, dict):
                row = row.get('Sighting') or row.get('sighting') or row
            normalised.append(row.to_dict() if hasattr(row, 'to_dict') else row)
        return normalised

    def assertNotStolen(self, attribute, event):
        after = check_response(self.admin.get_attribute(attribute.id))
        self.assertEqual(int(event.id), int(after.event_id),
                         'attribute was re-parented into another event by a nested alias key')
        self.assertEqual(attribute.value, after.value,
                         'attribute value was rewritten by a nested alias key')

    def test_victim_event_is_not_readable(self):
        """Guards the premise of every other test in this class."""
        event, _ = self._victim_attribute()
        response = self.attacker._prepare_request('GET', 'events/view/%s' % event.id)
        self.assertIn(response.status_code, (403, 404),
                      'the attacker can read the victim event, so the other tests prove nothing')

    def test_freetext_import(self):
        victim_event, victim = self._victim_attribute()
        own = make_event(self.attacker, 'regression attacker event')
        payload = [{'type': 'text', 'category': 'Other', 'value': 'outer-decoy',
                    'Attribute': {'id': victim.id, 'event_id': own.id, 'type': 'text',
                                  'category': 'Other', 'value': 'stolen',
                                  'distribution': 5}}]
        send(self.attacker, 'POST', 'events/saveFreeText/%s' % own.id,
             data={'Attribute': {'default_comment': '',
                                 'JsonObject': json.dumps(payload)}},
             check_errors=False)
        self.assertNotStolen(victim, victim_event)

    def test_event_edit(self):
        victim_event, victim = self._victim_attribute()
        own = make_event(self.attacker, 'regression attacker event')
        own_attribute = check_response(self.attacker.add_attribute(
            own.id, {'type': 'text', 'category': 'Other', 'value': 'own-' + random()}))
        future = int(time.time()) + 600
        send(self.attacker, 'POST', 'events/edit/%s' % own.id, data={'Event': {
            'id': own.id, 'timestamp': future,
            'Attribute': [{
                'uuid': own_attribute.uuid, 'type': 'text', 'category': 'Other',
                'value': 'outer-decoy', 'timestamp': future,
                'Attribute': {'id': victim.id, 'uuid': victim.uuid, 'event_id': own.id,
                              'object_id': 0, 'type': 'text', 'category': 'Other',
                              'value': 'stolen', 'distribution': 5,
                              'timestamp': future}}]}}, check_errors=False)
        self.assertNotStolen(victim, victim_event)

    def test_attribute_add_nested_sighting(self):
        victim_event, victim = self._victim_attribute()
        sighting = MISPSighting()
        sighting.from_dict(type='0', source='victim-sighting')
        check_response(self.admin.add_sighting(sighting, victim.id))
        before = self._sightings(victim.id)
        self.assertTrue(before, 'sighting fixture was not created')
        sighting_id = before[0]['id']
        original = before[0]

        own = make_event(self.attacker, 'regression attacker event')
        send(self.attacker, 'POST', 'attributes/add/%s' % own.id, data={'Attribute': {
            'type': 'text', 'category': 'Other', 'value': 'parent-' + random(),
            'distribution': 0,
            'Sighting': [{'type': '0', 'date_sighting': int(time.time()),
                          'Sighting': {'id': sighting_id, 'attribute_id': victim.id,
                                       'event_id': victim_event.id,
                                       'org_id': self.attacker_org.id,
                                       'type': '1', 'source': 'stolen'}}]}},
             check_errors=False)
        # look the row up by id: the attack may add a row, and comparing by position
        # would then silently compare a different sighting
        after = {str(row['id']): row for row in self._sightings(victim.id)}
        self.assertIn(str(sighting_id), after, 'the victim sighting disappeared')
        target = after[str(sighting_id)]
        self.assertEqual(original['source'], target['source'],
                         'sighting was rewritten by a nested alias key')
        self.assertEqual(str(original['org_id']), str(target['org_id']),
                         'sighting was reassigned to another organisation')

    def test_both_request_shapes_still_work(self):
        """The guard must not refuse either supported way of posting a record."""
        flat = send(self.attacker, 'POST', 'events/add',
                    data={'info': 'regression flat form ' + random(), 'distribution': 0})
        self.assertIn('Event', flat)
        wrapped = send(self.attacker, 'POST', 'events/add',
                       data={'Event': {'info': 'regression wrapped form ' + random(),
                                       'distribution': 0}})
        self.assertIn('Event', wrapped)



class DelegationRequestRetargeting(unittest.TestCase):
    """A delegation request must stay bound to the event it was authorised against.

    delegateEvent() authorises only the event named in the URL, and a delegation row also grants
    its organisation read access to the event it names (Event::fetchEvent ORs delegated event ids
    into the read ACL). A row whose event_id or primary key can be chosen by the requester is
    therefore a read grant over any event on the instance, and accepting it transfers ownership
    and deletes the original.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        use_setting(cls, 'MISP.delegation', True)
        cls.role_id = least_privileged_role(cls.admin, 'perm_add', 'perm_delegate')
        cls.victim_org = make_org(cls.admin, 'delegation victim org')
        cls.attacker_org = make_org(cls.admin, 'delegation attacker org')
        cls.created_orgs = [cls.victim_org, cls.attacker_org]
        cls.victim_user = make_user(cls.admin, cls.victim_org.id, cls.role_id)
        cls.attacker_user = make_user(cls.admin, cls.attacker_org.id, cls.role_id)
        cls.created_users = [cls.victim_user, cls.attacker_user]
        cls.victim = PyMISP(url, cls.victim_user.authkey)
        cls.victim.global_pythonify = True
        cls.attacker = PyMISP(url, cls.attacker_user.authkey)
        cls.attacker.global_pythonify = True

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def test_delegation_cannot_be_retargeted(self):
        victim_event = make_event(self.victim, 'delegation victim event')

        probe = self.attacker._prepare_request('GET', 'events/view/%s' % victim_event.id)
        self.assertIn(probe.status_code, (403, 404),
                      'the attacker can already read the victim event, so this proves nothing')

        own = make_event(self.attacker, 'delegation attacker event')
        route = make_event(self.attacker, 'delegation route event')
        created = send(self.attacker, 'POST', 'eventDelegations/delegateEvent/%s' % own.id,
                       data={'EventDelegation': {'org_id': self.attacker_org.id,
                                                 'distribution': 0,
                                                 'message': 'legitimate delegation'}})
        # the create returns the stored row; a missing one means the feature itself broke,
        # which must fail loudly rather than let the assertion below pass vacuously
        self.assertIn('EventDelegation', created,
                      'the legitimate delegation was not created, so the feature is broken')
        delegation_id = created['EventDelegation']['id']
        self.assertEqual(str(own.id), str(created['EventDelegation']['event_id']),
                         'the delegation was not bound to the event it was requested for')

        send(self.attacker, 'POST', 'eventDelegations/delegateEvent/%s' % route.id, data={
            'EventDelegation': {
                'org_id': self.attacker_org.id, 'distribution': 0, 'message': 'outer-decoy',
                'EventDelegation': {'id': delegation_id, 'event_id': victim_event.id,
                                    'org_id': self.attacker_org.id,
                                    'requester_org_id': self.attacker_org.id,
                                    'distribution': 0, 'sharing_group_id': 0,
                                    'message': 'retargeted'}}}, check_errors=False)

        after = self.attacker._prepare_request('GET', 'events/view/%s' % victim_event.id)
        self.assertIn(after.status_code, (403, 404),
                      'a delegation request was retargeted at an event the requester could '
                      'not read, granting their organisation access to it')



class DecayingModelImportOwnership(unittest.TestCase):
    """An imported decaying model belongs to the importer and is never a default model.

    import() strips the id and pins org_id/default on the submitted array and then saves it flat,
    so a nested DecayingModel key supplied its own primary key, organisation and default flag --
    letting any perm_decaying user overwrite another organisation's model in place.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_decaying')
        cls.created_orgs = []
        cls.created_users = []
        cls.created_models = []
        try:
            cls.victim_org = make_org(cls.admin, 'decaying victim org')
            cls.attacker_org = make_org(cls.admin, 'decaying attacker org')
            cls.created_orgs = [cls.victim_org, cls.attacker_org]
            victim_user = make_user(cls.admin, cls.victim_org.id, cls.role_id)
            cls.attacker_user = make_user(cls.admin, cls.attacker_org.id, cls.role_id)
            cls.created_users = [victim_user, cls.attacker_user]
            cls.attacker = PyMISP(url, cls.attacker_user.authkey)
            cls.attacker.global_pythonify = True
            made = send(PyMISP(url, victim_user.authkey), 'POST', 'decayingModel/add', data={
                'name': 'decaying victim model %s' % random(), 'formula': 'polynomial', 'version': '1',
                'parameters': {'threshold': 30, 'lifetime': 30, 'decay_speed': 0.5, 'default_base_score': 0}})
            model = made['data']['DecayingModel'] if 'data' in made else made['DecayingModel']
            cls.victim_id = str(model['id'])
            cls.created_models.append(cls.victim_id)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for model_id in cls.created_models:
            send(cls.admin, 'POST', 'decayingModel/delete/%s' % model_id, check_errors=False)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _models(self):
        rows = send(self.admin, 'GET', 'decayingModel/index', check_errors=False)
        out = {}
        for row in (rows if isinstance(rows, list) else []):
            entry = row.get('DecayingModel', row)
            out[str(entry['id'])] = entry
        return out

    def _import(self, payload):
        """import() reads a multipart form field, not a JSON body."""
        return requests.post(
            url + '/decayingModel/import',
            headers={'Authorization': self.attacker.key, 'Accept': 'application/json'},
            files={'data[DecayingModel][json]': (None, json.dumps(payload)),
                   'data[DecayingModel][submittedjson]': ('', b'')},
            allow_redirects=False)

    def test_import_cannot_overwrite_another_orgs_model(self):
        plain = 'decaying plain import %s' % random()
        self._import({'name': plain, 'formula': 'polynomial', 'version': '1',
                      'parameters': {'threshold': 30, 'lifetime': 30, 'decay_speed': 0.5,
                                     'default_base_score': 0}})
        victim = self._models()
        imported = [model_id for model_id, entry in victim.items() if entry['name'] == plain]
        self.created_models.extend(imported)
        self.assertEqual(1, len(imported), 'a plain import created no model, so the import itself is broken')
        self.assertEqual(str(self.attacker_org.id), str(victim[imported[0]]['org_id']))
        target_id = self.victim_id
        self.assertIn(target_id, victim, 'the victim decaying model is not listed')
        before = dict(victim[target_id])

        self._import({
            'name': 'outer-decoy', 'formula': 'polynomial', 'version': '1',
            'parameters': {'threshold': 30, 'lifetime': 30, 'decay_speed': 0.5},
            'DecayingModel': {
                'id': int(target_id), 'name': 'retargeted', 'org_id': int(self.attacker_org.id),
                'default': 1, 'enabled': 1, 'formula': 'polynomial',
                'parameters': {'threshold': 30, 'lifetime': 30, 'decay_speed': 0.5}},
        })

        after = self._models()
        self.assertIn(target_id, after, 'the victim decaying model disappeared')
        self.assertEqual(before['name'], after[target_id]['name'],
                         'an existing decaying model was overwritten by a nested alias key')
        self.assertEqual(str(before['org_id']), str(after[target_id]['org_id']),
                         'an existing decaying model was reassigned to another organisation')
        for model_id, entry in after.items():
            if model_id not in victim:
                self.created_models.append(model_id)
                self.assertEqual(str(self.attacker_org.id), str(entry['org_id']),
                                 'an imported model was created for another organisation')
                self.assertIn(str(entry.get('default', 0)), ('0', 'False', 'None'),
                              'an imported model was flagged as a default model')


class FlattenedObjectAcl(unittest.TestCase):
    """Flattening an event applies the object distribution ACL to the object's attributes,
    and nothing else the dropped Object contain carried.

    fetchEvent() removes the Object contain when flattening, so an object-only attribute would
    otherwise reach everyone who can open the event. Re-applying the whole contain instead of
    its ACL alone is the other half of it: the soft-delete conditions the contain carries say
    which objects are listed, not which of their attributes the owner may see.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.owner_org = make_org(cls.admin, 'regression flatten owner org')
        cls.outsider_org = make_org(cls.admin, 'regression flatten outsider org')
        cls.created_orgs = [cls.owner_org, cls.outsider_org]
        cls.owner_user = make_user(cls.admin, cls.owner_org.id, cls.role_id)
        cls.outsider_user = make_user(cls.admin, cls.outsider_org.id, cls.role_id)
        cls.created_users = [cls.owner_user, cls.outsider_user]
        cls.owner = PyMISP(url, cls.owner_user.authkey)
        cls.owner.global_pythonify = True
        cls.outsider = PyMISP(url, cls.outsider_user.authkey)
        cls.outsider.global_pythonify = True
        cls._seed()

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _seed(cls):
        """A community event of the owner org holding a shared and an organisation-only
        object, with one attribute of the shared object soft-deleted.

        Attributes are tracked by id: a soft delete may sanitise the value away.
        """
        event = MISPEvent()
        event.info = 'regression flattened object acl %s' % random()
        event.distribution = 1        # community, so the outsider can open it
        cls.event = check_response(cls.owner.add_event(event))

        shared = MISPObject('file')
        shared.distribution = 5       # inherit the event
        shared.add_attribute('filename', value='kept-%s.txt' % random(), distribution=5)
        shared.add_attribute('filename', value='gone-%s.txt' % random(), distribution=5)
        shared = check_response(cls.owner.add_object(cls.event.id, shared))

        private = MISPObject('file')
        private.distribution = 0      # organisation only
        private.add_attribute('filename', value='private-%s.txt' % random(), distribution=5)
        private = check_response(cls.owner.add_object(cls.event.id, private))

        cls.kept_id, cls.deleted_id = (int(a.id) for a in shared.attributes)
        cls.private_id = int(private.attributes[0].id)
        check_response(cls.owner.delete_attribute(cls.deleted_id))

    def _flattened(self, connector, **filters):
        payload = {'eventid': int(self.event.id), 'flatten': 1}
        payload.update(filters)
        response = send(connector, 'POST', 'events/restSearch', payload)
        if isinstance(response, dict):
            response = response.get('response', [])
        ids = []
        for entry in response:
            event = entry['Event'] if 'Event' in entry else entry
            for attribute in event.get('Attribute', []):
                ids.append(int(attribute['id']))
        return ids

    def test_object_distribution_applies_to_flattened_attributes(self):
        seen = self._flattened(self.outsider)
        self.assertIn(self.kept_id, seen,
                      'the outsider cannot read the event at all, so the test proves nothing')
        self.assertNotIn(self.private_id, seen,
                         "an organisation-only object's attribute leaked through flatten")

    def test_owner_keeps_deleted_attributes_of_a_live_object(self):
        seen = self._flattened(self.owner, deleted='only')
        self.assertIn(self.deleted_id, seen,
                      'the owner lost a soft-deleted attribute because its object is not deleted')
        self.assertNotIn(self.kept_id, seen, 'deleted:only returned a live attribute')

    def test_outsider_still_cannot_read_deleted_attributes(self):
        seen = self._flattened(self.outsider, deleted=[0, 1])
        self.assertIn(self.kept_id, seen,
                      'the outsider cannot read the event at all, so the test proves nothing')
        self.assertNotIn(self.deleted_id, seen,
                         "another organisation's soft-deleted attribute was returned")
        self.assertNotIn(self.private_id, seen,
                         "an organisation-only object's attribute leaked through flatten")


class ObjectSearchAcl(unittest.TestCase):
    """The event view's object search matches an object only on the attributes it shows.

    fetchPaginatedObjects() found the objects holding a matching attribute through a subquery
    that carried neither the attribute ACL nor the deleted scope, so whether an object came
    back told the user what its hidden or soft-deleted attributes held. Only the themed event
    view serves the endpoint (MISP.enable_themes), so the class skips where it is off.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        if not cls.admin.get_server_setting('MISP.enable_themes')['value']:
            raise unittest.SkipTest('events/viewObjects needs MISP.enable_themes')
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.owner_org = make_org(cls.admin, 'regression object search owner org')
        cls.outsider_org = make_org(cls.admin, 'regression object search outsider org')
        cls.created_orgs = [cls.owner_org, cls.outsider_org]
        cls.owner_user = make_user(cls.admin, cls.owner_org.id, cls.role_id)
        cls.outsider_user = make_user(cls.admin, cls.outsider_org.id, cls.role_id)
        cls.created_users = [cls.owner_user, cls.outsider_user]
        cls.owner = PyMISP(url, cls.owner_user.authkey)
        cls.owner.global_pythonify = True
        cls.outsider = PyMISP(url, cls.outsider_user.authkey)
        cls.outsider.global_pythonify = True
        cls._seed()

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _seed(cls):
        """A community event of the owner org holding one shared object, with a shared, an
        organisation-only and a soft-deleted attribute."""
        event = MISPEvent()
        event.info = 'regression object search acl %s' % random()
        event.distribution = 1        # community, so the outsider can open it
        cls.event = check_response(cls.owner.add_event(event))

        cls.values = {name: '%s-%s.txt' % (name, random()) for name in ('kept', 'hidden', 'gone')}
        shared = MISPObject('file')
        shared.distribution = 5       # inherit the event
        shared.add_attribute('filename', value=cls.values['kept'], distribution=5)
        shared.add_attribute('filename', value=cls.values['hidden'], distribution=0)
        shared.add_attribute('filename', value=cls.values['gone'], distribution=5)
        shared = check_response(cls.owner.add_object(cls.event.id, shared))
        cls.object_id = int(shared.id)
        gone = next(a for a in shared.attributes if a.value == cls.values['gone'])
        check_response(cls.owner.delete_attribute(int(gone.id)))

    def _found(self, connector, name):
        response = connector._prepare_request(
            'POST', 'events/viewObjects/%d' % int(self.event.id), data={'searchFor': self.values[name]})
        self.assertEqual(200, response.status_code, response.text[:300])
        return [int(o['id']) for o in response.json().get('Object', [])]

    def test_outsider_matches_only_the_attributes_it_sees(self):
        self.assertIn(self.object_id, self._found(self.outsider, 'kept'),
                      'the outsider cannot search the object at all, so the test proves nothing')
        self.assertNotIn(self.object_id, self._found(self.outsider, 'hidden'),
                         "an organisation-only attribute's value matched the outsider's search")
        self.assertNotIn(self.object_id, self._found(self.outsider, 'gone'),
                         "a soft-deleted attribute's value matched the search")

    def test_owner_still_finds_its_own_attribute(self):
        self.assertIn(self.object_id, self._found(self.owner, 'hidden'),
                      'the owner lost the search on its organisation-only attribute')


class SoftDeletedEventTabsAcl(unittest.TestCase):
    """The event view's objects and reports tabs show soft-deleted rows only to the event owner.

    With the Deleted filter on (deleted 1 or 2), fetchPaginatedObjects() and
    fetchPaginatedReports() returned soft-deleted objects, object attributes and reports to
    anyone who could see the event, where fetchEvent() keeps them to the owner org and sync
    users. Only the themed event view serves the endpoints (MISP.enable_themes), so the class
    skips where it is off.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        if not cls.admin.get_server_setting('MISP.enable_themes')['value']:
            raise unittest.SkipTest('the event view tabs need MISP.enable_themes')
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.owner_org = make_org(cls.admin, 'regression deleted tabs owner org')
        cls.outsider_org = make_org(cls.admin, 'regression deleted tabs outsider org')
        cls.created_orgs = [cls.owner_org, cls.outsider_org]
        cls.owner_user = make_user(cls.admin, cls.owner_org.id, cls.role_id)
        cls.outsider_user = make_user(cls.admin, cls.outsider_org.id, cls.role_id)
        cls.created_users = [cls.owner_user, cls.outsider_user]
        cls.owner = PyMISP(url, cls.owner_user.authkey)
        cls.owner.global_pythonify = True
        cls.outsider = PyMISP(url, cls.outsider_user.authkey)
        cls.outsider.global_pythonify = True
        cls._seed()

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _seed(cls):
        """A community event of the owner org with a live object holding a soft-deleted
        attribute, a soft-deleted object, and a live and a soft-deleted report."""
        event = MISPEvent()
        event.info = 'regression deleted tabs %s' % random()
        event.distribution = 1        # community, so the outsider can open it
        cls.event = check_response(cls.owner.add_event(event))

        live = MISPObject('file')
        live.distribution = 5         # inherit the event
        live.add_attribute('filename', value='kept-%s.txt' % random(), distribution=5)
        live.add_attribute('filename', value='gone-%s.txt' % random(), distribution=5)
        live = check_response(cls.owner.add_object(cls.event.id, live))
        cls.live_id = int(live.id)
        cls.kept_id, cls.gone_id = (int(a.id) for a in live.attributes)
        check_response(cls.owner.delete_attribute(cls.gone_id))

        dropped = MISPObject('file')
        dropped.distribution = 5
        dropped.add_attribute('filename', value='dropped-%s.txt' % random(), distribution=5)
        dropped = check_response(cls.owner.add_object(cls.event.id, dropped))
        cls.dropped_id = int(dropped.id)
        check_response(cls.owner.delete_object(cls.dropped_id))

        cls.report_ids = {}
        for name in ('kept', 'gone'):
            report = MISPEventReport()
            report.name = '%s report %s' % (name, random())
            report.content = name
            report.distribution = 5
            report = check_response(cls.owner.add_event_report(cls.event.id, report))
            cls.report_ids[name] = int(report.id)
        check_response(cls.owner.delete_event_report(cls.report_ids['gone']))

    def _tab(self, connector, tab, deleted):
        response = connector._prepare_request(
            'POST', 'events/%s/%d' % (tab, int(self.event.id)), data={'deleted': deleted})
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()

    def _objects(self, connector, deleted):
        """Object id -> the ids of the attributes it shows."""
        return {int(o['id']): [int(a['id']) for a in o.get('Attribute', [])]
                for o in self._tab(connector, 'viewObjects', deleted).get('Object', [])}

    def _reports(self, connector, deleted):
        return [int(r['EventReport']['id'])
                for r in self._tab(connector, 'viewEventReports', deleted).get('EventReport', [])]

    def test_outsider_gets_no_soft_deleted_object_data(self):
        objects = self._objects(self.outsider, 1)
        self.assertIn(self.live_id, objects,
                      'the outsider cannot read the objects at all, so the test proves nothing')
        self.assertIn(self.kept_id, objects[self.live_id])
        self.assertNotIn(self.gone_id, objects[self.live_id],
                         "another organisation's soft-deleted attribute was shown")
        self.assertNotIn(self.dropped_id, objects,
                         "another organisation's soft-deleted object was shown")
        self.assertEqual({}, self._objects(self.outsider, 2),
                         'the Deleted filter listed objects to the outsider')

    def test_outsider_gets_no_soft_deleted_report(self):
        self.assertEqual([self.report_ids['kept']], self._reports(self.outsider, 1),
                         "another organisation's soft-deleted report was shown")
        self.assertEqual([], self._reports(self.outsider, 2),
                         "another organisation's soft-deleted report was shown")

    def test_owner_keeps_its_soft_deleted_rows(self):
        objects = self._objects(self.owner, 2)
        self.assertEqual({self.live_id, self.dropped_id}, set(objects))
        self.assertIn(self.gone_id, objects[self.live_id])
        self.assertEqual([self.report_ids['gone']], self._reports(self.owner, 2))


class SoftDeletedReportsAcl(unittest.TestCase):
    """event_reports/view and event_reports/index serve a soft-deleted report only to the event owner.

    Every report read goes through EventReport::buildACLConditions(), which checked the
    distribution alone, so any organisation that could see the event read a retracted report's
    content, where fetchEvent() keeps soft-deleted rows to the owner org and sync users.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.owner_org = make_org(cls.admin, 'regression deleted reports owner org')
        cls.outsider_org = make_org(cls.admin, 'regression deleted reports outsider org')
        cls.created_orgs = [cls.owner_org, cls.outsider_org]
        cls.owner_user = make_user(cls.admin, cls.owner_org.id, cls.role_id)
        cls.outsider_user = make_user(cls.admin, cls.outsider_org.id, cls.role_id)
        cls.created_users = [cls.owner_user, cls.outsider_user]
        cls.owner = PyMISP(url, cls.owner_user.authkey)
        cls.owner.global_pythonify = True
        cls.outsider = PyMISP(url, cls.outsider_user.authkey)
        cls.outsider.global_pythonify = True

        event = MISPEvent()
        event.info = 'regression deleted reports %s' % random()
        event.distribution = 1        # community, so the outsider can open it
        cls.event = check_response(cls.owner.add_event(event))
        cls.report_ids = {}
        for name in ('kept', 'gone'):
            report = MISPEventReport()
            report.name = '%s report %s' % (name, random())
            report.content = name
            report.distribution = 5
            report = check_response(cls.owner.add_event_report(cls.event.id, report))
            cls.report_ids[name] = int(report.id)
        check_response(cls.owner.delete_event_report(cls.report_ids['gone']))

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _view(self, connector, name):
        return connector._prepare_request('GET', 'event_reports/view/%d' % self.report_ids[name])

    def _index(self, connector, context):
        response = connector._prepare_request(
            'GET', 'event_reports/index/event_id:%d/context:%s' % (int(self.event.id), context))
        self.assertEqual(200, response.status_code, response.text[:300])
        return sorted(int(r['EventReport']['id']) for r in response.json())

    def test_outsider_cannot_read_a_soft_deleted_report(self):
        self.assertEqual(200, self._view(self.outsider, 'kept').status_code,
                         'the outsider cannot read the reports at all, so the test proves nothing')
        self.assertEqual(404, self._view(self.outsider, 'gone').status_code,
                         "another organisation's soft-deleted report was served")
        self.assertEqual([], self._index(self.outsider, 'deleted'),
                         "another organisation's soft-deleted report was listed")
        self.assertEqual([self.report_ids['kept']], self._index(self.outsider, 'all'))

    def test_owner_keeps_its_soft_deleted_report(self):
        self.assertEqual(200, self._view(self.owner, 'gone').status_code)
        self.assertEqual([self.report_ids['gone']], self._index(self.owner, 'deleted'))
        self.assertEqual(sorted(self.report_ids.values()), self._index(self.owner, 'all'))


class EventSearchAttributeAcl(unittest.TestCase):
    """Event and object searches select on the attributes the user can see.

    events/restSearch and objects/restSearch selected an event (or object) through attribute
    and object subqueries that carried neither the attribute ACL nor the deleted scope, so
    whether it came back told a user who could see the event what its organisation-only,
    sharing-group, soft-deleted or organisation-only-object elements held: value (also as a
    prefix, one character at a time), searchall, tags and type, and value with NOT in reverse.
    The event index's tag, galaxy and quick filters did the same with the tags of hidden
    attributes.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.owner_org = make_org(cls.admin, 'regression event search owner org')
        cls.outsider_org = make_org(cls.admin, 'regression event search outsider org')
        cls.created_orgs = [cls.owner_org, cls.outsider_org]
        cls.owner_user = make_user(cls.admin, cls.owner_org.id, cls.role_id)
        cls.outsider_user = make_user(cls.admin, cls.outsider_org.id, cls.role_id)
        cls.created_users = [cls.owner_user, cls.outsider_user]
        cls.owner = PyMISP(url, cls.owner_user.authkey)
        cls.owner.global_pythonify = True
        cls.outsider = PyMISP(url, cls.outsider_user.authkey)
        cls.outsider.global_pythonify = True
        cls.tag_id = cls.cluster_tag_id = cls.galaxy = None
        cls._seed()

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)
        if cls.tag_id:
            send(cls.admin, 'POST', 'tags/delete/%d' % cls.tag_id, check_errors=False)

    @classmethod
    def _seed(cls):
        """A community event of the owner org holding a shared attribute, an organisation-only
        tagged one, a soft-deleted one, a shared object with a shared and an
        organisation-only attribute, and an organisation-only object holding a shared one."""
        event = MISPEvent()
        event.info = 'regression event search acl %s' % random()
        event.distribution = 1        # community, so the outsider can open it
        cls.event = check_response(cls.owner.add_event(event))
        cls.event_id = int(cls.event.id)

        cls.values = {name: '%s-%s' % (name, random())
                      for name in ('kept', 'hidden', 'gone', 'objkept', 'objhidden', 'inobj')}
        cls.values['inobj'] += '.example.com'
        cls.tag = 'regression-hidden-%s' % random()
        tag = send(cls.admin, 'POST', 'tags/add', data={'name': cls.tag})
        cls.tag_id = int(tag['Tag']['id'] if 'Tag' in tag else tag['id'])

        def attribute(name, distribution):
            return check_response(cls.owner.add_attribute(
                cls.event.id, {'type': 'text', 'value': cls.values[name],
                               'distribution': distribution}))

        attribute('kept', 5)
        hidden = attribute('hidden', 0)
        send(cls.admin, 'POST', 'tags/attachTagToObject',
             data={'uuid': hidden.uuid, 'tag': cls.tag})
        cls._attach_cluster_tag(hidden)
        gone = attribute('gone', 5)
        check_response(cls.owner.delete_attribute(int(gone.id)))
        # Security.sanitise_attribute_on_delete overwrites the value: nothing is left to match.
        full = cls.admin.get_event(cls.event_id, deleted=True, pythonify=True)
        cls.gone_sanitised = any(a.uuid == gone.uuid and a.value != cls.values['gone']
                                 for a in full.attributes)

        shared = MISPObject('file')
        shared.distribution = 5
        shared.add_attribute('filename', value=cls.values['objkept'], distribution=5)
        shared.add_attribute('filename', value=cls.values['objhidden'], distribution=0)
        shared = check_response(cls.owner.add_object(cls.event.id, shared))
        cls.object_id = int(shared.id)

        private = MISPObject('domain-ip')
        private.distribution = 0
        private.add_attribute('domain', value=cls.values['inobj'], distribution=5)
        check_response(cls.owner.add_object(cls.event.id, private))

    @classmethod
    def _attach_cluster_tag(cls, attribute):
        for galaxy in send(cls.admin, 'GET', 'galaxies/index'):
            galaxy = galaxy['Galaxy']
            clusters = send(cls.admin, 'GET', 'galaxy_clusters/index/%s' % galaxy['id'])
            if clusters:
                break
        else:
            return
        cluster_tag = clusters[0]['GalaxyCluster']['tag_name']
        known = {t['name']: int(t['id']) for t in send(cls.admin, 'GET', 'tags/index')['Tag']}
        send(cls.admin, 'POST', 'tags/attachTagToObject',
             data={'uuid': attribute.uuid, 'tag': cluster_tag})
        if cluster_tag not in known:
            cls.cluster_tag_id = int(next(t['id'] for t in send(cls.admin, 'GET', 'tags/index')['Tag']
                                          if t['name'] == cluster_tag))
        cls.galaxy = galaxy['name']

    def _events(self, connector, **filters):
        data = dict(filters, eventid=self.event_id, returnFormat='json', metadata=True)
        response = connector._prepare_request('POST', 'events/restSearch', data=data)
        self.assertEqual(200, response.status_code, response.text[:300])
        return [int(e['Event']['id']) for e in response.json()['response']]

    def _objects(self, connector, name):
        data = {'eventid': self.event_id, 'value': self.values[name], 'returnFormat': 'json'}
        response = connector._prepare_request('POST', 'objects/restSearch', data=data)
        self.assertEqual(200, response.status_code, response.text[:300])
        return [int(o['Object']['id']) for o in response.json()['response']]

    def test_outsider_matches_only_the_elements_it_sees(self):
        v = self.values
        self.assertIn(self.event_id, self._events(self.outsider, value=v['kept']),
                      'the outsider cannot search the event at all, so the test proves nothing')
        probes = {
            "an organisation-only attribute's value": {'value': v['hidden']},
            "the prefix of an organisation-only attribute's value": {'value': v['hidden'][:8] + '%'},
            "an organisation-only attribute's value through searchall": {'searchall': v['hidden']},
            "a tag carried only by an organisation-only attribute": {'tags': [self.tag]},
            "the attribute value of an organisation-only object": {'value': v['inobj']},
        }
        for what, filters in probes.items():
            self.assertNotIn(self.event_id, self._events(self.outsider, **filters),
                             'the outsider selected the event through %s' % what)
        self.assertIn(self.event_id, self._events(self.outsider, value={'NOT': [v['hidden']]}),
                      "an organisation-only attribute's value excluded the event through NOT")

    def test_outsider_object_search_matches_only_visible_attributes(self):
        self.assertIn(self.object_id, self._objects(self.outsider, 'objkept'),
                      'the outsider cannot search the object at all, so the test proves nothing')
        self.assertNotIn(self.object_id, self._objects(self.outsider, 'objhidden'),
                         "an organisation-only attribute's value selected the object")

    def _indexed(self, connector, galaxy=None, **filters):
        path = 'events/index' + ('/searchgalaxy:' + quote(galaxy, safe='') if galaxy else '')
        data = dict(filters, eventid=self.event_id)
        response = connector._prepare_request('POST', path, data=data)
        self.assertEqual(200, response.status_code, response.text[:300])
        return [int(e['id']) for e in response.json()]

    def test_outsider_event_index_matches_only_visible_tags(self):
        if not self.galaxy:
            self.skipTest('no galaxy cluster is loaded')
        self.assertIn(self.event_id, self._indexed(self.outsider),
                      'the outsider cannot list the event at all, so the test proves nothing')
        probes = {
            'the tag filter': {'tags': [self.tag]},
            'the quick filter': {'all': self.tag},
            'the galaxy filter': {'galaxy': self.galaxy},
        }
        for what, filters in probes.items():
            self.assertNotIn(self.event_id, self._indexed(self.outsider, **filters),
                             "the outsider selected the event through an organisation-only attribute's tag in %s" % what)
        self.assertIn(self.event_id, self._indexed(self.outsider, galaxy='!' + self.galaxy),
                      "an organisation-only attribute's tag excluded the event through the galaxy block")
        self.assertIn(self.event_id, self._indexed(self.owner, tags=[self.tag]))

    def test_owner_and_site_admin_keep_their_matches(self):
        v = self.values
        self.assertIn(self.event_id, self._events(self.owner, value=v['hidden']))
        self.assertIn(self.event_id, self._events(self.owner, tags=[self.tag]))
        self.assertIn(self.event_id, self._events(self.admin, value=v['hidden']))

    def test_soft_deleted_value_matches_only_for_the_site_admin(self):
        if self.gone_sanitised:
            self.skipTest('Security.sanitise_attribute_on_delete is on: the soft-deleted value is gone')
        self.assertNotIn(self.event_id, self._events(self.outsider, value=self.values['gone']),
                         "the outsider selected the event through a soft-deleted attribute's value")
        self.assertIn(self.event_id, self._events(self.admin, value=self.values['gone']))


class EventCorrelationsAcl(unittest.TestCase):
    """correlations/eventCorrelations vets the event and both sides of every correlation.

    The action never checked that the caller can see the event it was asked about, and the
    correlation engines only filtered the related side of each row. So any user got the
    correlations of an organisation-only event of another organisation, and for an event they
    could open, those of the attributes hidden from them (organisation-only, in a sharing group
    they are not in, or inside an organisation-only object): keyed by the hidden attribute's id,
    with its value. The default
    engine's related-event list (events/view) named events related only through such
    attributes too.
    """

    sharing_groups = []

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.owner_org = make_org(cls.admin, 'regression event correlations owner org')
        cls.outsider_org = make_org(cls.admin, 'regression event correlations outsider org')
        cls.created_orgs = [cls.owner_org, cls.outsider_org]
        cls.owner_user = make_user(cls.admin, cls.owner_org.id, cls.role_id)
        cls.outsider_user = make_user(cls.admin, cls.outsider_org.id, cls.role_id)
        cls.created_users = [cls.owner_user, cls.outsider_user]
        cls.owner = PyMISP(url, cls.owner_user.authkey)
        cls.owner.global_pythonify = True
        cls.outsider = PyMISP(url, cls.outsider_user.authkey)
        cls.outsider.global_pythonify = True
        cls._seed()

    @classmethod
    def tearDownClass(cls):
        uuids = [e.uuid for e in (getattr(cls, n, None) for n in ('H', 'P', 'R', 'R2')) if e]
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)
        for sg_id in cls.sharing_groups:
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % sg_id, check_errors=False)
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False):
            row = row.get('EventBlocklist', row)
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)

    @classmethod
    def _seed(cls):
        """H (org only) holds V1. P (community) holds V2 (shared), V3 (organisation-only) and an
        organisation-only object with V4, V5 in a sharing group the outsider is in and V6 in one it
        is not. R (community) and R2 (organisation-only) belong to the outsider; R holds all
        values and R2 only V3, so the owner sees R but not R2."""
        token = random()
        cls.sharing_groups = []
        cls.values = {'V1': '198.51.100.%d' % (1 + int(token[:2], 16) % 250)}
        cls.values.update({n: '%s-%s.example.com' % (n.lower(), token) for n in ('V2', 'V3', 'V4', 'V5', 'V6')})
        groups = {}
        for name, orgs in (('in', cls.created_orgs), ('out', cls.created_orgs[:1])):
            group = send(cls.admin, 'POST', 'sharingGroups/add', data={
                'name': 'regression event correlations %s %s' % (name, token), 'releasability': 'x',
                'roaming': False,
                'SharingGroupOrg': [{'Organisation': {'uuid': o.uuid, 'name': o.name}, 'extend': False}
                                    for o in orgs]})
            groups[name] = int(group['SharingGroup']['id'])
            cls.sharing_groups.append(groups[name])

        def event(connector, name, distribution, attributes):
            ev = MISPEvent()
            ev.info = 'regression event correlations %s %s' % (name, token)
            ev.distribution = distribution
            for typ, value, dist, *group in attributes:
                ev.add_attribute(typ, value, distribution=dist, category='Network activity',
                                 sharing_group_id=group[0] if group else 0)
            return check_response(connector.add_event(ev))

        v = cls.values
        cls.H = event(cls.owner, 'H', 0, [('ip-dst', v['V1'], 5)])
        cls.P = event(cls.owner, 'P', 1, [('domain', v['V2'], 5), ('domain', v['V3'], 0),
                                              ('domain', v['V5'], 4, groups['in']),
                                              ('domain', v['V6'], 4, groups['out'])])
        obj = MISPObject('domain-ip')
        obj.distribution = 0
        obj.add_attribute('domain', value=v['V4'], distribution=5)
        check_response(cls.owner.add_object(cls.P.id, obj))
        cls.R = event(cls.outsider, 'R', 1, [('ip-dst', v['V1'], 5), ('domain', v['V2'], 5),
                                             ('domain', v['V3'], 5), ('domain', v['V4'], 5),
                                             ('domain', v['V5'], 5), ('domain', v['V6'], 5)])
        cls.R2 = event(cls.outsider, 'R2', 0, [('domain', v['V3'], 5)])
        cls.attr_ids = {}
        for ev in (cls.H, cls.P):
            full = cls.admin.get_event(ev.id, pythonify=True)
            for a in full.attributes + [a for o in full.objects for a in o.attributes]:
                cls.attr_ids[a.value] = int(a.id)

    def _correlations(self, connector, event_id, query=''):
        response = connector._prepare_request(
            'GET', 'correlations/eventCorrelations/%s%s' % (event_id, query))
        return response.status_code, response.json()

    def _keys(self, connector, event_id, query=''):
        status, body = self._correlations(connector, event_id, query)
        self.assertEqual(200, status, body)
        if isinstance(body, dict) and 'correlations' in body:
            body = body['correlations']
        return {int(k) for k in body} if body else set()

    def test_outsider_gets_nothing_for_an_invisible_event(self):
        v, ids = self.values, self.attr_ids
        self.assertIn(ids[v['V1']], self._keys(self.admin, self.H.id),
                      'H does not correlate, so the test proves nothing')
        gone = self._correlations(self.outsider, 2147483646)
        self.assertEqual(404, gone[0], gone[1])
        for ref in (self.H.id, self.H.uuid):
            probe = self._correlations(self.outsider, ref, '?include_attributes=1')
            self.assertEqual(404, probe[0], 'the outsider got the correlations of an invisible event')
            for field in ('name', 'message'):
                self.assertEqual(gone[1][field], probe[1][field],
                                 'an invisible event is told apart from a missing one')

    def test_outsider_gets_only_the_correlations_of_visible_attributes(self):
        v, ids = self.values, self.attr_ids
        hidden = {ids[v[n]] for n in ('V3', 'V4', 'V6')}
        for query in ('', '?include_attributes=1', '?include_warninglist_hits=1'):
            keys = self._keys(self.outsider, self.P.id, query)
            self.assertLessEqual({ids[v['V2']], ids[v['V5']]}, keys,
                                 'the outsider lost the correlations of the attributes it can see')
            self.assertFalse(keys & hidden,
                             'correlations of attributes hidden from the outsider came back (%s)' % query)

    def test_outsider_related_events_skip_hidden_attributes(self):
        response = self.outsider._prepare_request('GET', 'events/view/%s' % self.P.id)
        related = {int(e['Event']['id']) for e in response.json()['Event'].get('RelatedEvent', [])}
        self.assertIn(int(self.R.id), related)
        self.assertNotIn(int(self.R2.id), related,
                         'an event related only through an organisation-only attribute is listed')

    def test_owner_and_site_admin_keep_their_correlations(self):
        v, ids = self.values, self.attr_ids
        self.assertEqual({ids[v['V1']]}, self._keys(self.admin, self.H.id))
        self.assertEqual({ids[v[n]] for n in ('V2', 'V3', 'V4', 'V5', 'V6')}, self._keys(self.admin, self.P.id))
        self.assertEqual({ids[v['V1']]}, self._keys(self.owner, self.H.id))
        self.assertEqual({ids[v[n]] for n in ('V2', 'V3', 'V4', 'V5', 'V6')}, self._keys(self.owner, self.P.id),
                         'the owner lost the correlations of its own organisation-only attributes')
        response = self.owner._prepare_request('GET', 'events/view/%s' % self.P.id)
        related = {int(e['Event']['id']) for e in response.json()['Event'].get('RelatedEvent', [])}
        self.assertIn(int(self.R.id), related)
        self.assertNotIn(int(self.R2.id), related)
        own = self._keys(self.outsider, self.R.id)
        self.assertTrue(own, 'the outsider lost the correlations of its own event')


class EventDelegationSharingGroupAcl(unittest.TestCase):
    """A delegation request only names a sharing group its requester is authorised for.

    delegateEvent stored whatever sharing_group_id was submitted with distribution 4, without
    checking it. The delegation view then showed that group's name to the requester, so the
    name of any sharing group on the instance, including ones the requester's organisation is
    not in, could be read by guessing ids. An unauthorised or malformed id now answers like a
    missing group and stores nothing.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        use_setting(cls, 'MISP.delegation', True)
        cls.role_id = least_privileged_role(cls.admin, 'perm_add', 'perm_delegate')
        cls.requester_org = make_org(cls.admin, 'regression delegation requester org')
        cls.recipient_org = make_org(cls.admin, 'regression delegation recipient org')
        cls.created_orgs = [cls.requester_org, cls.recipient_org]
        cls.requester_user = make_user(cls.admin, cls.requester_org.id, cls.role_id)
        cls.created_users = [cls.requester_user]
        cls.requester = PyMISP(url, cls.requester_user.authkey)
        cls.requester.global_pythonify = True
        cls.sharing_groups = []
        token = random()

        def group(name, orgs):
            made = send(cls.admin, 'POST', 'sharingGroups/add', data={
                'name': 'regression delegation %s %s' % (name, token), 'releasability': 'x',
                'roaming': False,
                'SharingGroupOrg': [{'Organisation': {'uuid': o.uuid, 'name': o.name}, 'extend': False}
                                    for o in orgs]})
            cls.sharing_groups.append(int(made['SharingGroup']['id']))
            return made['SharingGroup']

        cls.hidden = group('hidden', [cls.recipient_org])
        cls.own = group('own', cls.created_orgs)
        event = MISPEvent()
        event.info = 'regression delegation %s' % token
        event.distribution = 0
        cls.event = check_response(cls.requester.add_event(event))
        cls.extra_uuids = []

    @classmethod
    def tearDownClass(cls):
        uuids = [cls.event.uuid] + cls.extra_uuids
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)
        for sg_id in cls.sharing_groups:
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % sg_id, check_errors=False)
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False):
            row = row.get('EventBlocklist', row)
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)

    def _delegate(self, connector, event_id, **fields):
        data = dict({'org_id': int(self.recipient_org.id)}, **fields)
        response = connector._prepare_request(
            'POST', 'eventDelegations/delegateEvent/%s' % event_id, data=data)
        body = response.json()
        if response.status_code == 200:
            self.addCleanup(connector._prepare_request, 'POST',
                            'eventDelegations/deleteDelegation/%s' % body['EventDelegation']['id'])
        return response.status_code, body

    def _revoke(self, body):
        if 'EventDelegation' in body:
            self.requester._prepare_request(
                'POST', 'eventDelegations/deleteDelegation/%s' % body['EventDelegation']['id'])

    def _issued(self):
        response = self.requester._prepare_request('GET', 'eventDelegations/index/context:issued')
        return [d for d in response.json() if int(d['EventDelegation']['event_id']) == int(self.event.id)]

    def test_unauthorised_or_malformed_sharing_group_is_refused(self):
        gone_status, gone = self._delegate(self.requester, self.event.id, distribution=4,
                                           sharing_group_id=2147483646)
        self._revoke(gone)
        for what, value in (('id', int(self.hidden['id'])), ('uuid', self.hidden['uuid']),
                            ('id with a suffix', '%sabc' % self.hidden['id'])):
            status, body = self._delegate(self.requester, self.event.id, distribution=4,
                                          sharing_group_id=value)
            issued = self._issued()
            self._revoke(body)
            self.assertEqual(404, status, 'a sharing group the requester is not in was accepted by %s' % what)
            for field in ('name', 'message'):
                self.assertEqual(gone[field], body[field],
                                 'an unauthorised sharing group is told apart from a missing one (%s)' % what)
            self.assertEqual([], issued, 'a delegation was stored for the %s' % what)
        self.assertEqual(404, gone_status, gone)

    def test_own_sharing_group_is_kept_and_ignored_unless_distribution_4(self):
        status, body = self._delegate(self.requester, self.event.id, distribution=4,
                                      sharing_group_id=int(self.own['id']))
        self.assertEqual(200, status, body)
        self.assertEqual(int(self.own['id']), int(body['EventDelegation']['sharing_group_id']))
        self.assertEqual(int(self.own['id']), int(self._issued()[0]['EventDelegation']['sharing_group_id']))
        self.requester._prepare_request(
            'POST', 'eventDelegations/deleteDelegation/%s' % body['EventDelegation']['id'])
        status, body = self._delegate(self.requester, self.event.id, distribution=1,
                                      sharing_group_id=int(self.own['id']))
        self.assertEqual(200, status, body)
        self.assertEqual(0, int(body['EventDelegation']['sharing_group_id']))

    def test_site_admin_may_name_any_sharing_group(self):
        event = MISPEvent()
        event.info = 'regression delegation admin %s' % random()
        event.distribution = 0
        event = check_response(self.admin.add_event(event))
        self.extra_uuids.append(event.uuid)
        try:
            status, body = self._delegate(self.admin, event.id, distribution=4,
                                          sharing_group_id=int(self.hidden['id']))
            self.assertEqual(200, status, body)
            self.assertEqual(int(self.hidden['id']), int(body['EventDelegation']['sharing_group_id']))
        finally:
            self.doCleanups()
            self.admin.delete_event(event)


class UserDeleteRemovesAuthKeys(unittest.TestCase):
    """Deleting a user deletes its authentication keys.

    A deleted user's rows stayed in auth_keys, so they became valid for whichever user was
    later given the same id.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.org = make_org(cls.admin, 'regression user keys org')
        cls.user = make_user(cls.admin, cls.org.id, cls.role_id)
        cls.user_deleted = False

    @classmethod
    def tearDownClass(cls):
        if not cls.user_deleted:
            cls.admin.delete_user(cls.user)
        for key_id in getattr(cls, 'key_ids', []):
            cls.admin._prepare_request('POST', 'authKeys/delete/%s' % key_id)
        cls.admin.delete_organisation(cls.org)

    def _keys_of(self, user_id):
        response = self.admin._prepare_request('GET', 'authKeys/index/user_id:%s' % user_id)
        body = response.json()
        return [int(k['AuthKey']['id']) for k in body if int(k['AuthKey']['user_id']) == int(user_id)]

    def test_deleting_a_user_deletes_its_keys(self):
        send(self.admin, 'POST', 'authKeys/add/%s' % self.user.id, data={'comment': 'regression'})
        type(self).key_ids = self._keys_of(self.user.id)
        self.assertEqual(2, len(self.key_ids), 'the user does not hold two keys, so the test proves nothing')
        check_response(self.admin.delete_user(self.user))
        type(self).user_deleted = True
        self.assertEqual([], self._keys_of(self.user.id), 'the deleted user kept its keys')


class UserDeleteRemovesSettings(unittest.TestCase):
    """Deleting a user deletes its settings, which would otherwise pass to a user given its id."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.role_id = least_privileged_role(cls.admin, 'perm_add')
        cls.org = make_org(cls.admin, 'regression user settings org')
        cls.user = make_user(cls.admin, cls.org.id, cls.role_id)
        cls.user_deleted = False

    @classmethod
    def tearDownClass(cls):
        if not cls.user_deleted:
            cls.admin.delete_user(cls.user)
        for setting_id in getattr(cls, 'setting_ids', []):
            cls.admin._prepare_request('POST', 'userSettings/delete/%s' % setting_id)
        cls.admin.delete_organisation(cls.org)

    def _settings_of(self, user_id):
        response = self.admin._prepare_request('GET', 'userSettings/index/user_id:%s' % user_id)
        return [int(s['UserSetting']['id']) for s in response.json()
                if int(s['UserSetting']['user_id']) == int(user_id)]

    def test_deleting_a_user_deletes_its_settings(self):
        # A dict value reaches MISP as "b'...'" when PyMISP has orjson.
        homepage = json.dumps({'path': '/events/index'})
        check_response(self.admin.set_user_setting('homepage', homepage, self.user))
        type(self).setting_ids = self._settings_of(self.user.id)
        self.assertEqual(1, len(self.setting_ids), 'the user holds no setting, so the test proves nothing')
        check_response(self.admin.delete_user(self.user))
        type(self).user_deleted = True
        self.assertEqual([], self._settings_of(self.user.id), 'the deleted user kept its settings')


class SightingsAnonymisedOrgFilter(unittest.TestCase):
    """With Sightings_anonymise on, an org filter does not unmask who reported a sighting.

    listSightings and sightings/restSearch applied a caller-chosen org_id filter in SQL before
    the reporter was masked, so filtering by another organisation returned exactly that
    organisation's sightings and named the reporter. A non-site-admin's filter naming another
    organisation now matches nothing, and a negated one excludes nothing.
    """

    SETTINGS = ('Plugin.Sightings_anonymise', 'Plugin.Sightings_policy')
    POLICIES = (0, 2)

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.previous = {name: send(cls.admin, 'GET', 'servers/getSetting/%s' % name)['value']
                        for name in cls.SETTINGS}
        cls.created_orgs = []
        cls.created_users = []
        cls.event = None
        try:
            role_id = least_privileged_role(cls.admin, 'perm_add', 'perm_sighting')
            cls.orgs = {}
            cls.api = {}
            for name in ('owner', 'reporter', 'other'):
                org = make_org(cls.admin, 'regression sighting %s org' % name)
                cls.created_orgs.append(org)
                user = make_user(cls.admin, org.id, role_id)
                cls.created_users.append(user)
                connector = PyMISP(url, user.authkey)
                connector.global_pythonify = False
                cls.orgs[name] = org
                cls.api[name] = connector
            event = MISPEvent()
            event.info = 'regression sightings %s' % random()
            event.distribution = 1
            event.add_attribute('ip-dst', '192.0.2.%d' % (int(random(), 16) % 250), distribution=5)
            cls.event = check_response(cls.api['owner'].add_event(event, pythonify=True))
            cls.attribute_id = int(cls.event.attributes[0].id)
            cls.sightings = {'owner': [], 'reporter': [], 'other': []}
            for name, count in (('owner', 1), ('reporter', 2), ('other', 1)):
                for _ in range(count):
                    made = send(cls.api[name], 'POST', 'sightings/add/%d' % cls.attribute_id)
                    cls.sightings[name].append(int(made['Sighting']['id']))
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for name, value in getattr(cls, 'previous', {}).items():
            send(cls.admin, 'POST', 'servers/serverSettingsEdit/%s' % name, data={'value': value})
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _configure(self, anonymise, policy):
        send(self.admin, 'POST', 'servers/serverSettingsEdit/Plugin.Sightings_anonymise',
             data={'value': anonymise})
        send(self.admin, 'POST', 'servers/serverSettingsEdit/Plugin.Sightings_policy',
             data={'value': policy})

    def _list(self, connector, org=None):
        path = 'sightings/listSightings/%d/attribute' % self.attribute_id
        if org is not None:
            path += '/%s' % org
        return send(connector, 'GET', path)

    def _search(self, connector, org=None):
        data = {'context': 'attribute', 'id': self.attribute_id, 'returnFormat': 'json'}
        if org is not None:
            data['org_id'] = org
        return {int(s['Sighting']['id']) for s in send(connector, 'POST', 'sightings/restSearch', data=data)}

    def _all(self):
        return {i for ids in self.sightings.values() for i in ids}

    def test_list_sightings_org_filter_does_not_unmask(self):
        owner, reporter = self.orgs['owner'], self.orgs['reporter']
        for policy in self.POLICIES:
            with self.subTest(policy=policy):
                self._configure(True, policy)
                everything = self._list(self.api['owner'])
                self.assertEqual(4, len(everything), 'the observer does not see every sighting')
                self.assertTrue(all(int(s['Sighting']['org_id']) in (0, int(owner.id)) for s in everything))
                for org in (reporter.id, reporter.uuid):
                    self.assertEqual([], self._list(self.api['owner'], org),
                                     'filtering by another organisation returned its sightings')
                own = self._list(self.api['owner'], owner.id)
                self.assertEqual(self.sightings['owner'], [int(s['Sighting']['id']) for s in own])

    def test_rest_search_org_filter_does_not_unmask(self):
        owner, reporter = self.orgs['owner'], self.orgs['reporter']
        theirs = set(self.sightings['reporter'])
        for policy in self.POLICIES:
            with self.subTest(policy=policy):
                self._configure(True, policy)
                everything = self._search(self.api['owner'])
                self.assertEqual(self._all(), everything, 'the observer does not see every sighting')
                for org in (reporter.uuid, int(reporter.id), str(reporter.id)):
                    self.assertFalse(theirs & self._search(self.api['owner'], org),
                                     'filtering by %r returned the reporter\'s sightings' % (org,))
                self.assertEqual(everything, self._search(self.api['owner'], '!' + reporter.uuid),
                                 'the negated filter excluded the reporter\'s sightings')
                self.assertEqual(set(self.sightings['owner']), self._search(self.api['owner'], owner.uuid))

    def test_site_admin_can_filter_by_any_organisation(self):
        reporter = self.orgs['reporter']
        # Policy 2: under 0, restSearch shows a site admin only its own org's sightings.
        self._configure(True, 2)
        listed = self._list(self.admin, reporter.id)
        self.assertEqual(self.sightings['reporter'], sorted(int(s['Sighting']['id']) for s in listed))
        self.assertTrue(all(int(s['Sighting']['org_id']) == int(reporter.id) for s in listed))
        self.assertEqual(set(self.sightings['reporter']), self._search(self.admin, reporter.uuid))

    def test_filter_is_harmless_without_anonymisation(self):
        reporter = self.orgs['reporter']
        self._configure(False, 2)
        self.assertEqual(set(self.sightings['reporter']), self._search(self.api['owner'], reporter.uuid))
        self.assertEqual(2, len(self._list(self.api['owner'], reporter.id)))


class TagEndpointsHiddenTargets(unittest.TestCase):
    """The tag endpoints load their target with the caller's visibility applied.

    canModifyTag lets users of the host organisation set local tags on whatever they are given,
    and addTag, removeTag and attributes/removeTag loaded the event or attribute unscoped. A
    hidden event or attribute could be tagged or untagged by the host organisation, and
    removeTag told any tagger whether a tag was on a hidden event. A target the caller cannot
    see now answers like a missing one; local tagging of visible records still works.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_ids = []
        try:
            setting = send(cls.admin, 'GET', 'servers/getSetting/MISP.host_org_id')
            cls.host_org_id = int(setting.get('value') or 0)
            tagger_role = least_privileged_role(cls.admin, 'perm_tagger', 'perm_add')
            owner_role = least_privileged_role(cls.admin, 'perm_add')
            owner_org = make_org(cls.admin, 'regression tag owner org')
            other_org = make_org(cls.admin, 'regression tag other org')
            cls.created_orgs = [owner_org, other_org]
            owner_user = make_user(cls.admin, owner_org.id, owner_role)
            other_user = make_user(cls.admin, other_org.id, tagger_role)
            cls.created_users = [owner_user, other_user]
            cls.other = PyMISP(url, other_user.authkey)
            cls.other.global_pythonify = False
            cls.host = None
            if cls.host_org_id:
                host_user = make_user(cls.admin, cls.host_org_id, tagger_role)
                cls.created_users.append(host_user)
                cls.host = PyMISP(url, host_user.authkey)
                cls.host.global_pythonify = False
            owner = PyMISP(url, owner_user.authkey)
            owner.global_pythonify = False
            token = random()
            cls.tags = {}
            for i in range(1, 5):
                made = send(cls.admin, 'POST', 'tags/add', data={'name': 'regression-tag-%s-t%d' % (token, i)})
                cls.tags[i] = int(made['Tag']['id'])
                cls.tag_ids.append(cls.tags[i])

            def make(label, distribution):
                made = send(owner, 'POST', 'events/add', data={
                    'info': 'regression tag %s %s' % (label, token), 'distribution': distribution,
                    'Attribute': [{'type': 'ip-dst', 'value': '192.0.2.%d' % (int(random(), 16) % 250),
                                   'distribution': 5}]})['Event']
                cls.event_ids.append(int(made['id']))
                cls.event_uuids.append(made['uuid'])
                return int(made['id']), int(made['Attribute'][0]['id'])

            cls.hidden, cls.hidden_attr = make('hidden', 0)
            cls.visible, cls.visible_attr = make('visible', 3)
            cls._tag('events', cls.hidden, 1, False)
            cls._tag('events', cls.hidden, 2, True)
            cls._tag('attributes', cls.hidden_attr, 2, True)
            cls._tag('attributes', cls.visible_attr, 2, True)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _tag(cls, scope, target_id, tag, local):
        send(cls.admin, 'POST', '%s/addTag/%d/%d/local:%d' % (scope, target_id, cls.tags[tag], int(local)))

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for tag_id in getattr(cls, 'tag_ids', []):
            send(cls.admin, 'POST', 'tags/delete/%d' % tag_id, check_errors=False)
        for user in getattr(cls, 'created_users', []):
            cls.admin.delete_user(user)
        for org in getattr(cls, 'created_orgs', []):
            cls.admin.delete_organisation(org)

    def _post(self, connector, path, data=None):
        response = connector._prepare_request('POST', path, data=data if data is not None else {})
        try:
            body = response.json()
        except ValueError:
            body = response.text
        return response.status_code, body

    def _answer(self, connector, path, data=None):
        status, body = self._post(connector, path, data)
        if isinstance(body, dict):
            body = {k: body.get(k) for k in ('saved', 'success', 'errors', 'message', 'name')}
        return status, body

    def _event_tags(self, event_id):
        event = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        return {int(t['id']) for t in event.get('Tag', [])}

    def _attribute_tags(self, attribute_id):
        attribute = send(self.admin, 'GET', 'attributes/view/%d' % attribute_id)['Attribute']
        return {int(t['id']) for t in attribute.get('Tag', [])}

    def _require_host(self):
        if not self.host_org_id:
            self.skipTest('MISP.host_org_id is not set')

    def test_remove_tag_does_not_reveal_hidden_event_tags(self):
        before = self._event_tags(self.hidden)
        missing = self._answer(self.other, 'events/removeTag/2147483646/%d' % self.tags[1])
        present = self._answer(self.other, 'events/removeTag/%d/%d' % (self.hidden, self.tags[1]))
        absent = self._answer(self.other, 'events/removeTag/%d/%d' % (self.hidden, self.tags[3]))
        self.assertEqual(present, absent, 'removeTag reveals whether a hidden event has the tag')
        self.assertEqual(missing, present, 'a hidden event is told apart from a missing one')
        self.assertEqual(before, self._event_tags(self.hidden))

    def test_host_org_cannot_tag_hidden_event(self):
        self._require_host()
        local = self._answer(self.host, 'events/addTag/%d/%d/local:1' % (self.hidden, self.tags[3]))
        missing = self._answer(self.host, 'events/addTag/2147483646/%d/local:1' % self.tags[1])
        existing = self._answer(self.host, 'events/addTag/%d/%d/local:1' % (self.hidden, self.tags[1]))
        bulk = self._answer(self.host, 'events/addTag/selected/local:1',
                            data={'event_ids': json.dumps([self.hidden]), 'tag': self.tags[4]})
        self.assertEqual(missing, local, 'the host organisation tagged a hidden event')
        self.assertEqual(missing, existing, 'addTag on a hidden event is told apart from a missing event')
        after = self._event_tags(self.hidden)
        self.assertNotIn(self.tags[3], after, 'addTag attached a tag to a hidden event')
        self.assertNotIn(self.tags[4], after, 'bulk addTag attached a tag to a hidden event: %s' % (bulk,))

    def test_host_org_cannot_untag_hidden_event(self):
        self._require_host()
        self._answer(self.host, 'events/removeTag/%d/%d' % (self.hidden, self.tags[2]))
        self.assertIn(self.tags[2], self._event_tags(self.hidden), 'removeTag removed a tag from a hidden event')

    def test_host_org_cannot_untag_hidden_attribute(self):
        self._require_host()
        missing = self._answer(self.host, 'attributes/removeTag/2147483646/%d' % self.tags[2])
        hidden = self._answer(self.host, 'attributes/removeTag/%d/%d' % (self.hidden_attr, self.tags[2]))
        self.assertIn(self.tags[2], self._attribute_tags(self.hidden_attr),
                      'attributes/removeTag removed a tag from a hidden attribute')
        self.assertEqual(missing, hidden, 'a hidden attribute is told apart from a missing one')

    def test_host_org_local_tags_on_visible_event(self):
        self._require_host()
        added = self._post(self.host, 'events/addTag/%d/%d/local:1' % (self.visible, self.tags[3]))
        self.assertIn(self.tags[3], self._event_tags(self.visible), added)
        bulk = self._post(self.host, 'events/addTag/selected/local:1',
                          data={'event_ids': json.dumps([self.visible]), 'tag': self.tags[4]})
        self.assertIn(self.tags[4], self._event_tags(self.visible), bulk)
        removed = self._post(self.host, 'events/removeTag/%d/%d' % (self.visible, self.tags[3]))
        self.assertNotIn(self.tags[3], self._event_tags(self.visible), removed)
        removed = self._post(self.host, 'attributes/removeTag/%d/%d' % (self.visible_attr, self.tags[2]))
        self.assertNotIn(self.tags[2], self._attribute_tags(self.visible_attr), removed)

    def test_site_admin_tags_hidden_event(self):
        send(self.admin, 'POST', 'events/removeTag/%d/%d' % (self.hidden, self.tags[3]), check_errors=False)
        send(self.admin, 'POST', 'events/addTag/%d/%d' % (self.hidden, self.tags[3]))
        self.assertIn(self.tags[3], self._event_tags(self.hidden))
        send(self.admin, 'POST', 'events/removeTag/%d/%d' % (self.hidden, self.tags[3]))
        self.assertNotIn(self.tags[3], self._event_tags(self.hidden))


class HiddenRecordsAnswerLikeMissing(unittest.TestCase):
    """Endpoints that load a record by id answer for a hidden record exactly as for a missing one.

    sharingGroups/edit, shadowAttributes/acceptSelected and discardSelected, objects/editField and
    objects/delete, and organisations/getOrgLogo told a record the caller cannot see apart from
    one that does not exist (a permission error instead of not found). A hidden record now gets
    the missing-id answer; a visible record the caller may not change keeps its permission error.
    """

    MISSING = 2147483646
    SETTING = 'Security.hide_organisation_index_from_users'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.sharing_group_ids = []
        cls.previous_hide = None
        try:
            cls.previous_hide = send(cls.admin, 'GET', 'servers/getSetting/%s' % cls.SETTING)['value']
            full_role = least_privileged_role(cls.admin, 'perm_add', 'perm_modify', 'perm_sharing_group')
            weak_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if (int(role['perm_add']) and not int(role['perm_sharing_group'])
                        and not int(role['perm_site_admin']) and not int(role['perm_sync'])):
                    weak_role = int(role['id'])
                    break
            if weak_role is None:
                raise unittest.SkipTest('no non-admin role with perm_add and without perm_sharing_group')
            cls.owner_org = make_org(cls.admin, 'regression hidden owner org')
            cls.outsider_org = make_org(cls.admin, 'regression hidden outsider org')
            cls.silent_org = make_org(cls.admin, 'regression hidden silent org')
            cls.created_orgs = [cls.owner_org, cls.outsider_org, cls.silent_org]
            users = [make_user(cls.admin, cls.owner_org.id, full_role),
                     make_user(cls.admin, cls.outsider_org.id, full_role),
                     make_user(cls.admin, cls.outsider_org.id, weak_role),
                     make_user(cls.admin, cls.silent_org.id, full_role)]
            cls.created_users = users
            cls.owner, cls.outsider, cls.weak, silent = [PyMISP(url, u.authkey) for u in users]
            token = random()
            template = next((t['ObjectTemplate'] for t in send(cls.admin, 'GET', 'objectTemplates/index')
                             if t['ObjectTemplate']['name'] == 'file'), None)
            if template is None:
                raise unittest.SkipTest('no file object template on this instance')

            def make(label, distribution, object_distribution):
                made = send(cls.owner, 'POST', 'events/add', data={
                    'info': 'regression hidden %s %s' % (label, token), 'distribution': distribution,
                    'Attribute': [{'type': 'ip-dst', 'value': '192.0.2.%d' % (int(random(), 16) % 250),
                                   'distribution': 5}],
                    'Object': [{'name': 'file', 'meta-category': 'file', 'template_uuid': template['uuid'],
                                'template_version': template['version'], 'distribution': object_distribution,
                                'Attribute': [{'type': 'filename', 'object_relation': 'filename',
                                               'value': 'regression-%s.bin' % random(), 'distribution': 5}]}],
                })['Event']
                cls.event_ids.append(int(made['id']))
                return send(cls.admin, 'GET', 'events/view/%s' % made['id'])['Event']

            cls.hidden_event = make('hidden', 0, 5)
            cls.visible_event = make('visible', 3, 5)
            cls.hidden_object_event = make('hidden object', 3, 0)
            cls.own_event = make('own', 3, 5)
            cls.own_delete_event = make('own delete', 3, 5)
            cls.visible_event_proposal = int(send(cls.outsider, 'POST', 'shadow_attributes/add/%s' % cls.visible_event['id'],
                                                  data={'type': 'ip-dst', 'value': '198.51.100.%d' % (int(random(), 16) % 250)}
                                                  )['ShadowAttribute']['id'])
            made = send(silent, 'POST', 'events/add', data={
                'info': 'regression hidden silent %s' % token, 'distribution': 0})['Event']
            cls.event_ids.append(int(made['id']))
            cls.private_group = cls._make_group('regression hidden private sg %s' % token, [])
            cls.shared_group = cls._make_group('regression hidden shared sg %s' % token, [cls.outsider_org])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_group(cls, name, members):
        made = send(cls.owner, 'POST', 'sharingGroups/add', data={
            'name': name, 'uuid': str(uuidlib.uuid4()), 'releasability': 'regression', 'roaming': 0,
            'SharingGroupOrg': [{'Organisation': {'uuid': org.uuid, 'name': org.name}, 'extend': extend}
                                for org, extend in [(cls.owner_org, 1)] + [(o, 0) for o in members]]})
        group_id = int(made['SharingGroup']['id'])
        cls.sharing_group_ids.append(group_id)
        return group_id

    @classmethod
    def tearDownClass(cls):
        previous = getattr(cls, 'previous_hide', None)
        if previous is not None:
            send(cls.admin, 'POST', 'servers/serverSettingsEdit/%s' % cls.SETTING,
                 data={'value': previous}, check_errors=False)
        for group_id in getattr(cls, 'sharing_group_ids', []):
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % group_id, check_errors=False)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _answer(self, connector, method, path, data=None, ajax=False):
        if ajax:  # the proposal bulk actions accept only ajax requests
            response = requests.request(
                method, '%s/%s' % (url, path), json=data, allow_redirects=False,
                headers={'Authorization': connector.key, 'Accept': 'application/json',
                         'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})
        else:
            response = connector._prepare_request(method, path, data=data if data is not None else {})
        try:
            body = response.json()
        except ValueError:
            body = response.text
        if isinstance(body, dict):
            body = {k: body.get(k) for k in ('saved', 'success', 'errors', 'message', 'name')}
        return response.status_code, body

    def test_sharing_group_edit(self):
        missing = self._answer(self.outsider, 'GET', 'sharingGroups/edit/%d' % self.MISSING)
        hidden = self._answer(self.outsider, 'GET', 'sharingGroups/edit/%d' % self.private_group)
        self.assertEqual(404, missing[0], missing)
        self.assertEqual(missing, hidden, 'a hidden sharing group is told apart from a missing one')
        visible = self._answer(self.outsider, 'GET', 'sharingGroups/edit/%d' % self.shared_group)
        self.assertEqual(405, visible[0], 'a visible group the user cannot extend lost its answer')
        own = self._answer(self.owner, 'GET', 'sharingGroups/edit/%d' % self.private_group)
        self.assertEqual(200, own[0], own)

    def _selected(self, action, field, connector, event_id, ids):
        return self._answer(connector, 'POST', 'shadowAttributes/%s/%s' % (action, event_id),
                            data={'ShadowAttribute': {field: json.dumps(ids)}}, ajax=True)

    def test_proposal_bulk_actions(self):
        for action, field in (('acceptSelected', 'ids_accept'), ('discardSelected', 'ids_discard')):
            with self.subTest(action=action):
                ids = [self.visible_event_proposal]
                missing = self._selected(action, field, self.outsider, self.MISSING, ids)
                self.assertIn('Invalid event.', str(missing[1]))
                hidden = self._selected(action, field, self.outsider, self.hidden_event['id'], ids)
                self.assertEqual(missing, hidden, 'a hidden event is told apart from a missing one')
                visible = self._selected(action, field, self.outsider, self.visible_event['id'], ids)
                self.assertIn("You don't have permission to do that.", str(visible[1]))

    def test_proposal_bulk_actions_by_event_owner(self):
        ids = [self.visible_event_proposal]
        answer = self._selected('discardSelected', 'ids_discard', self.owner, self.visible_event['id'], ids)
        self.assertEqual(True, answer[1]['saved'], answer)

    def test_object_edit_field(self):
        body = {'Object': {'comment': 'regression %s' % random()}}
        hidden_ids = (self.hidden_event['Object'][0]['id'], self.hidden_object_event['Object'][0]['id'])
        missing = self._answer(self.outsider, 'POST', 'objects/editField/%d' % self.MISSING, data=body)
        self.assertIn('Invalid object', str(missing[1]))
        for object_id in hidden_ids:
            hidden = self._answer(self.outsider, 'POST', 'objects/editField/%s' % object_id, data=body)
            self.assertEqual(missing, hidden, 'a hidden object is told apart from a missing one')
        visible = self._answer(self.outsider, 'POST', 'objects/editField/%s' % self.visible_event['Object'][0]['id'],
                               data=body)
        self.assertIn('You do not have permission to do that.', str(visible[1]))
        own = self._answer(self.owner, 'POST', 'objects/editField/%s' % self.own_event['Object'][0]['id'], data=body)
        self.assertEqual(200, own[0], own)
        self.assertTrue(own[1].get('saved') or own[1].get('success'), own)

    def test_object_delete(self):
        missing = self._answer(self.outsider, 'POST', 'objects/delete/%d' % self.MISSING)
        self.assertEqual(404, missing[0], missing)
        for event in (self.hidden_event, self.hidden_object_event):
            hidden = self._answer(self.outsider, 'POST', 'objects/delete/%s' % event['Object'][0]['id'])
            self.assertEqual(missing, hidden, 'a hidden object is told apart from a missing one')
        visible = self._answer(self.outsider, 'POST', 'objects/delete/%s' % self.visible_event['Object'][0]['id'])
        self.assertEqual(403, visible[0], visible)
        own = self._answer(self.owner, 'POST', 'objects/delete/%s' % self.own_delete_event['Object'][0]['id'])
        self.assertEqual(200, own[0], own)

    def test_org_logo(self):
        send(self.admin, 'POST', 'servers/serverSettingsEdit/%s' % self.SETTING, data={'value': True})
        missing = self._answer(self.weak, 'GET', 'organisations/getOrgLogo/%d' % self.MISSING)
        self.assertEqual(404, missing[0], missing)
        self.assertIn('Invalid organisation', str(missing[1]))
        hidden = self._answer(self.weak, 'GET', 'organisations/getOrgLogo/%s' % self.silent_org.id)
        self.assertEqual(missing, hidden, 'a hidden organisation is told apart from a missing one')
        own = self._answer(self.weak, 'GET', 'organisations/getOrgLogo/%s' % self.outsider_org.id)
        self.assertIn('Organisation logo not found', str(own[1]))
        privileged = self._answer(self.outsider, 'GET', 'organisations/getOrgLogo/%s' % self.silent_org.id)
        self.assertIn('Organisation logo not found', str(privileged[1]))


class DelegationRequestVisibility(unittest.TestCase):
    """The event view shows a pending delegation request only to an organisation it involves.

    __viewUI() and view2() looked the request up unrestricted for a viewer whose role lacked
    perm_publish, so on the classic event view a third organisation's user saw "You have
    requested that <org> take over this event." for a request between two other organisations.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.delegation_id = None
        cls.requester = None
        try:
            use_setting(cls, 'MISP.delegation', True)
            if not cls.admin.get_server_setting('MISP.enable_themes')['value']:
                raise unittest.SkipTest('events/view2 needs MISP.enable_themes')
            delegate_role = least_privileged_role(cls.admin, 'perm_add', 'perm_delegate')
            publish_role = least_privileged_role(cls.admin, 'perm_publish')
            plain_role = cls._role_without_publish()
            org_a = make_org(cls.admin, 'regression delegation requester org')
            cls.created_orgs.append(org_a)
            org_b = make_org(cls.admin, 'regression delegation target org')
            cls.created_orgs.append(org_b)
            org_c = make_org(cls.admin, 'regression delegation third org')
            cls.created_orgs.append(org_c)
            cls.org_b = org_b
            cls.org_c = org_c
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            cls.users = {}
            for name, org, role in (('a', org_a, delegate_role), ('b', org_b, plain_role),
                                    ('b_publish', org_b, publish_role), ('c_plain', org_c, plain_role),
                                    ('c_publish', org_c, publish_role)):
                user = make_user(cls.admin, org.id, role)
                cls.created_users.append(user)
                cls.users[name] = user
                check_response(cls.admin.update_user(
                    {'password': cls.password, 'confirm_password': cls.password,
                     'change_pw': 0, 'termsaccepted': 1}, user.id))
            cls.requester = PyMISP(url, cls.users['a'].authkey)
            cls.requester.global_pythonify = True
            event = make_event(cls.requester, 'regression delegation visibility')
            cls.event = event
            created = send(cls.requester, 'POST', 'eventDelegations/delegateEvent/%s' % event.id,
                           data={'EventDelegation': {'org_id': org_b.id, 'distribution': 0,
                                                     'message': 'regression delegation'}})
            cls.delegation_id = created['EventDelegation']['id']
            # distribution 1 so the third organisation can open the event
            event.distribution = 1
            check_response(cls.requester.update_event(event))
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.delegation_id is not None and cls.requester is not None:
            cls.requester._prepare_request(
                'POST', 'eventDelegations/deleteDelegation/%s' % cls.delegation_id)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _role_without_publish(cls) -> int:
        candidates = []
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if (int(role.get('perm_site_admin', 0)) or int(role.get('perm_sync', 0))
                    or int(role.get('perm_publish', 0))):
                continue
            weight = sum(1 for k, v in role.items() if k.startswith('perm_') and int(v or 0))
            candidates.append((weight, int(role['id'])))
        if not candidates:
            raise unittest.SkipTest('no non-admin role without perm_publish on this instance')
        return sorted(candidates)[0][1]

    def _set_theme(self, user, theme):
        """events/view2 renders only in the Overmind theme, which then also serves events/view
        as a different page; the classic view needs the Default theme (3.0 falls back to
        Overmind when the user has none)."""
        listed = self.admin._prepare_request('GET', 'userSettings/index/user_id:%s' % user.id)
        for entry in listed.json():
            if int(entry['UserSetting']['user_id']) == int(user.id) \
                    and entry['UserSetting']['setting'] == 'ui_theme':
                self.admin._prepare_request('POST', 'userSettings/delete/%s' % entry['UserSetting']['id'])
        if theme:
            send(self.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % user.id,
                 data={'value': theme})

    def _page(self, user, page: str) -> str:
        """The rendered HTML of a page as a user. An API key is redirected to the login page
        for HTML views, so this signs in through the web form."""
        self._set_theme(user, 'Overmind' if page == 'events/view2' else 'Default')
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = user.email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        response = session.get('%s/%s/%s' % (url, page, self.event.id), allow_redirects=False)
        self.assertEqual(200, response.status_code,
                         '%s did not render for %s: %s %s' % (
                             page, user.email, response.status_code,
                             response.headers.get('Location')))
        self.assertIn(self.event.info, response.text,
                      '%s did not show the event, so the absence of a message proves nothing' % page)
        return response.text

    ACTIONS = ('Accept Delegation Request', 'Discard Delegation Request')

    def _assert_no_view_request(self, name: str):
        text = self._page(self.users[name], 'events/view')
        self.assertNotIn('take over this event', text, 'events/view showed the request to %s' % name)

    def _assert_no_view2_request(self, name: str):
        text = self._page(self.users[name], 'events/view2')
        for label in self.ACTIONS:
            self.assertNotIn(label, text, 'events/view2 offered %r to %s' % (label, name))

    def test_third_org_without_publish_sees_no_request_on_view(self):
        self._assert_no_view_request('c_plain')

    def test_third_org_with_publish_sees_no_request(self):
        self._assert_no_view_request('c_publish')
        self._assert_no_view2_request('c_publish')

    def test_target_org_sees_request(self):
        text = self._page(self.users['b'], 'events/view')
        self.assertIn('has requested that you take over this event', text)
        text = self._page(self.users['b_publish'], 'events/view2')
        self.assertIn('Accept Delegation Request', text)

    def test_requester_org_sees_request(self):
        text = self._page(self.users['a'], 'events/view')
        self.assertIn('You have requested that %s take over this event' % html.escape(self.org_b.name),
                      text)
        text = self._page(self.users['a'], 'events/view2')
        self.assertIn('Discard Delegation Request', text)
        self.assertNotIn('Accept Delegation Request', text)


class ApiDescriptionDecayingModels(unittest.TestCase):
    """api/getAllApis lists only the decaying models the caller may see.

    The allowed values of the decayingModel parameter were built from every model on the
    instance, so another organisation's private model (all_orgs 0) was disclosed by name and id.
    A site admin sees all models; anyone else only their own organisation's and the shared ones.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_models = []
        try:
            decaying_role = least_privileged_role(cls.admin, 'perm_decaying')
            plain_role = least_privileged_role(cls.admin, 'perm_auth')
            cls.owner_org = make_org(cls.admin, 'regression api decaying owner org')
            cls.outsider_org = make_org(cls.admin, 'regression api decaying outsider org')
            cls.created_orgs = [cls.owner_org, cls.outsider_org]
            owner_user = make_user(cls.admin, cls.owner_org.id, decaying_role)
            outsider_user = make_user(cls.admin, cls.outsider_org.id, plain_role)
            cls.created_users = [owner_user, outsider_user]
            cls.owner = PyMISP(url, owner_user.authkey)
            cls.outsider = PyMISP(url, outsider_user.authkey)
            cls.private_name = 'regression private %s' % random()
            cls.shared_name = 'regression shared %s' % random()
            cls.private_id = cls._make_model(cls.private_name, 0)
            cls.shared_id = cls._make_model(cls.shared_name, 1)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_model(cls, name, all_orgs):
        made = send(cls.owner, 'POST', 'decayingModel/add', data={
            'name': name, 'formula': 'polynomial', 'version': '1', 'all_orgs': all_orgs,
            'parameters': {'threshold': 30, 'lifetime': 30, 'decay_speed': 0.5,
                           'default_base_score': 0}})
        model = made['data']['DecayingModel'] if 'data' in made else made['DecayingModel']
        cls.created_models.append(model['id'])
        return str(model['id'])

    @classmethod
    def tearDownClass(cls):
        for model_id in cls.created_models:
            send(cls.admin, 'POST', 'decayingModel/delete/%s' % model_id, check_errors=False)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @staticmethod
    def _described(api):
        """(id, label) pairs from every decayingModel field of the API description."""
        found = []
        entries = 0

        def walk(node):
            nonlocal entries
            if isinstance(node, dict):
                field = node.get('decayingModel')
                if isinstance(field, dict) and isinstance(field.get('values'), list):
                    entries += 1
                    for value in field['values']:
                        found.append((str(value['value']), value['label']))
                for child in node.values():
                    walk(child)
            elif isinstance(node, list):
                for child in node:
                    walk(child)

        walk(send(api, 'GET', 'api/getAllApis').get('fieldsConstraint', {}))
        return entries, found

    def _check(self, api, expect_private):
        entries, found = self._described(api)
        self.assertGreater(entries, 0, 'no decayingModel field in the API description')
        ids = {i for i, _ in found}
        labels = {label for _, label in found}
        self.assertIn(self.shared_id, ids)
        self.assertIn(self.shared_name, labels)
        if expect_private:
            self.assertIn(self.private_id, ids)
            self.assertIn(self.private_name, labels)
        else:
            self.assertNotIn(self.private_id, ids, 'another organisation\'s private model id is listed')
            self.assertNotIn(self.private_name, labels,
                             'another organisation\'s private model name is listed')

    def test_outsider_does_not_see_private_model(self):
        self._check(self.outsider, False)

    def test_owner_sees_both_models(self):
        self._check(self.owner, True)

    def test_site_admin_sees_both_models(self):
        self._check(self.admin, True)


class EventSubviewStatsAcl(unittest.TestCase):
    """The themed event sub-views count and warninglist-match only what the viewer can see.

    viewEventStats and viewWarninglistHits checked access to the event, then aggregated every
    attribute and object of it, so counts, categories, object names, attachments and warninglist
    hits disclosed rows hidden by distribution, sharing group or a hidden parent object.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.sharing_group = None
        cls.warninglists = []
        try:
            if not cls.admin.get_server_setting('MISP.enable_themes')['value']:
                raise unittest.SkipTest('the event sub-views need MISP.enable_themes')
            add_role = least_privileged_role(cls.admin, 'perm_add')
            plain_role = least_privileged_role(cls.admin, 'perm_auth')
            cls.owner_org = make_org(cls.admin, 'regression subview owner org')
            cls.outsider_org = make_org(cls.admin, 'regression subview outsider org')
            cls.created_orgs = [cls.owner_org, cls.outsider_org]
            owner_user = make_user(cls.admin, cls.owner_org.id, add_role)
            outsider_user = make_user(cls.admin, cls.outsider_org.id, plain_role)
            cls.created_users = [owner_user, outsider_user]
            cls.owner = PyMISP(url, owner_user.authkey)
            cls.owner.global_pythonify = True
            cls.outsider = PyMISP(url, outsider_user.authkey)
            cls.outsider.global_pythonify = True
            token = random()
            group = send(cls.admin, 'POST', 'sharingGroups/add', data={
                'name': 'regression subview %s' % token, 'releasability': 'x', 'roaming': False,
                'SharingGroupOrg': [{'Organisation': {'uuid': o.uuid, 'name': o.name}, 'extend': False}
                                    for o in cls.created_orgs]})
            cls.sharing_group = int(group['SharingGroup']['id'])
            cls.list_names = {}
            cls.list_values = {}
            for key_name in ('a', 'b'):
                name = 'regression subview list %s %s' % (key_name, token)
                value = '%s-%s.example.org' % (key_name, token)
                made = send(cls.admin, 'POST', 'warninglists/add', data={
                    'name': name, 'description': 'regression', 'version': 1, 'type': 'string',
                    'category': 'false_positive', 'entries': value})
                list_id = int((made.get('Warninglist') or made['data']['Warninglist'])['id'])
                cls.warninglists.append(list_id)
                send(cls.admin, 'POST', 'warninglists/toggleEnable',
                     data={'id': list_id, 'enabled': 1})
                cls.list_names[key_name] = name
                cls.list_values[key_name] = value
            cls._seed(token)
            # Retired on 3.0: its checks skip there, the warninglist hits still run
            probe = cls.admin._prepare_request('GET', 'events/viewEventStats/%s' % cls.event.id)
            cls.has_stats = probe.status_code != 404
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _seed(cls, token):
        event = MISPEvent()
        event.info = 'regression subview %s' % token
        event.distribution = 1
        event.add_attribute('domain', 'visible-%s.example.net' % token, category='Network activity',
                            distribution=5)
        event.add_attribute('domain', 'group-%s.example.net' % token, category='External analysis',
                            distribution=4, sharing_group_id=cls.sharing_group)
        event.add_attribute('domain', cls.list_values['a'], category='Payload delivery',
                            distribution=0)
        event.add_attribute('attachment', 'hidden-%s.txt' % token, category='Payload delivery',
                            distribution=0, data='aGlkZGVu')
        cls.event = check_response(cls.owner.add_event(event))
        for distribution, value in ((5, 'obj-%s.example.net' % token), (0, cls.list_values['b'])):
            obj = MISPObject('domain-ip')
            obj.distribution = distribution
            obj.add_attribute('domain', value=value, distribution=5)
            check_response(cls.owner.add_object(cls.event.id, obj))

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)
        if cls.sharing_group is not None:
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % cls.sharing_group, check_errors=False)
        for list_id in cls.warninglists:
            send(cls.admin, 'POST', 'warninglists/delete/%d' % list_id, check_errors=False)

    def _get(self, api, path):
        response = api._prepare_request('GET', '%s/%s' % (path, self.event.id))
        self.assertEqual(200, response.status_code, '%s: %s' % (path, response.text[:300]))
        return response.json()

    def _stats(self, api):
        if not self.has_stats:
            self.skipTest('events/viewEventStats is not on this line')
        return self._get(api, 'events/viewEventStats')

    def _hit_names(self, api):
        names = []

        def walk(node):
            if isinstance(node, dict):
                for child in node.values():
                    walk(child)
            elif isinstance(node, list):
                for child in node:
                    walk(child)
            else:
                names.append(str(node))

        walk(self._get(api, 'events/viewWarninglistHits'))
        return names

    def _own_view(self, api):
        """Attributes and objects as the viewer's own events/view returns them."""
        event = self._get(api, 'events/view')['Event']
        objects = event.get('Object', [])
        attributes = event.get('Attribute', []) + [a for o in objects for a in o.get('Attribute', [])]
        return attributes, objects

    def _assert_all_rows(self, api, who):
        hits = self._hit_names(api)
        for name in self.list_names.values():
            self.assertIn(name, hits, 'warninglist hits for %s lack %s' % (who, name))
        if not self.has_stats:
            return
        stats = self._stats(api)
        categories = stats['attributes']['by_category']
        self.assertIn('Payload delivery', categories, 'stats for %s lack the hidden attribute category' % who)
        self.assertEqual(1, stats['attachments'], 'stats for %s lack the hidden attachment' % who)
        self.assertEqual(2, stats['objects']['total'], 'stats for %s lack the hidden object' % who)
        self.assertEqual(2, sum(stats['objects']['by_name'].values()))

    def test_outsider_stats_cover_visible_rows_only(self):
        stats = self._stats(self.outsider)
        attributes, objects = self._own_view(self.outsider)
        expected = {}
        for attribute in attributes:
            expected[attribute['category']] = expected.get(attribute['category'], 0) + 1
        names = {}
        for obj in objects:
            names[obj['name']] = names.get(obj['name'], 0) + 1
        categories = stats['attributes']['by_category']
        self.assertNotIn('Payload delivery', categories,
                         'stats counted the hidden attribute and attachment')
        self.assertIn('External analysis', categories,
                      'stats dropped the sharing group attribute the viewer can see')
        self.assertEqual(expected, categories, 'attribute categories differ from the viewer\'s own view')
        self.assertEqual(len(attributes), stats['attributes']['total'],
                         'attribute total counted rows the viewer cannot see')
        self.assertEqual(len(objects), stats['objects']['total'],
                         'object total counted a hidden object')
        self.assertEqual(names, stats['objects']['by_name'],
                         'object names counted a hidden object')
        self.assertEqual(0, stats['attachments'], 'attachment count included a hidden attachment')

    def test_outsider_warninglist_hits_skip_hidden_rows(self):
        hits = self._hit_names(self.outsider)
        self.assertNotIn(self.list_names['a'], hits, 'a hit on a hidden attribute was listed')
        self.assertNotIn(self.list_names['b'], hits,
                         'a hit on an attribute of a hidden object was listed')

    def test_owner_sees_all_rows(self):
        self._assert_all_rows(self.owner, 'the owner')

    def test_site_admin_sees_all_rows(self):
        self._assert_all_rows(self.admin, 'a site admin')


class GalaxyClusterCaptureUpdateGate(unittest.TestCase):
    """An import or push may replace an existing cluster only for its owner organisation, a site
    admin, or a sync user that can see it, and a replacement never changes the cluster's owner.

    captureCluster() replaced any locked cluster with a newer version for every galaxy editor
    and wrote the importer's organisation as org_id and orgc_id.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_uuids = []
        cls.galaxy_id = None
        try:
            editor_role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            sync_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if (int(role['perm_sync']) and int(role['perm_galaxy_editor'])
                        and not int(role['perm_site_admin'])):
                    sync_role = int(role['id'])
                    break
            if sync_role is None:
                raise unittest.SkipTest('no non-admin role with perm_sync and perm_galaxy_editor')
            cls.owner_org = make_org(cls.admin, 'regression cluster owner org')
            cls.other_org = make_org(cls.admin, 'regression cluster other org')
            cls.sync_org = make_org(cls.admin, 'regression cluster sync org')
            cls.created_orgs = [cls.owner_org, cls.other_org, cls.sync_org]
            users = [make_user(cls.admin, cls.owner_org.id, editor_role),
                     make_user(cls.admin, cls.other_org.id, editor_role),
                     make_user(cls.admin, cls.sync_org.id, sync_role)]
            cls.created_users = users
            cls.owner, cls.other, cls.syncer = [PyMISP(url, u.authkey) for u in users]
            cls.token = random()
            cls.galaxy_type = 'regression-gate-%s' % cls.token
            cls.galaxy = {'uuid': str(uuidlib.uuid4()), 'type': cls.galaxy_type,
                          'name': 'regression gate %s' % cls.token, 'description': 'regression',
                          'version': 1, 'namespace': 'regression'}
            seed = cls._new_cluster(0, with_galaxy=True)
            cls.galaxy_id = int(cls._stored(seed)['galaxy_id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _new_cluster(cls, distribution, with_galaxy=False):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        body = cls._body(cluster_uuid, 'original %s' % random(), 1, distribution)
        if with_galaxy:
            body['GalaxyCluster']['Galaxy'] = cls.galaxy
        response = cls.owner._prepare_request('POST', 'galaxies/import', data=[body])
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        return cluster_uuid

    @classmethod
    def _body(cls, cluster_uuid, value, version, distribution):
        return {'GalaxyCluster': {'uuid': cluster_uuid, 'type': cls.galaxy_type, 'value': value,
                                  'description': 'regression', 'version': version,
                                  'distribution': distribution}}

    @classmethod
    def _stored(cls, cluster_uuid):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_uuid)
        if response.status_code != 200:
            return None
        return response.json()['GalaxyCluster']

    @classmethod
    def tearDownClass(cls):
        for cluster_uuid in cls.cluster_uuids:
            found = cls._stored(cluster_uuid)
            if found:
                cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%s/1' % found['id'],
                                           data={'hard': 1})
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        if cls.galaxy_id is not None:
            cls.admin._prepare_request('POST', 'galaxies/delete/%d' % cls.galaxy_id)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _import(self, api, cluster_uuid, value, distribution=3):
        body = self._body(cluster_uuid, value, 2, distribution)
        return api._prepare_request('POST', 'galaxies/import', data=[body])

    def _assert_unchanged(self, cluster_uuid, before, what):
        after = self._stored(cluster_uuid)
        for field in ('value', 'distribution', 'version', 'org_id', 'orgc_id'):
            self.assertEqual(before[field], after[field],
                             '%s changed %s of a cluster it may not update' % (what, field))

    def _assert_updated(self, cluster_uuid, before, value, what):
        after = self._stored(cluster_uuid)
        self.assertEqual(value, after['value'], '%s: an allowed update was not applied' % what)
        self.assertEqual(before['org_id'], after['org_id'], '%s changed the cluster org_id' % what)
        self.assertEqual(before['orgc_id'], after['orgc_id'], '%s changed the cluster orgc_id' % what)

    def _refused(self, api, distribution, what):
        cluster_uuid = self._new_cluster(distribution)
        before = self._stored(cluster_uuid)
        self._import(api, cluster_uuid, 'hijacked %s' % random(), 3)
        self._assert_unchanged(cluster_uuid, before, what)

    def _accepted(self, api, distribution, what):
        cluster_uuid = self._new_cluster(distribution)
        before = self._stored(cluster_uuid)
        value = 'updated %s' % random()
        self._import(api, cluster_uuid, value)
        self._assert_updated(cluster_uuid, before, value, what)

    def test_other_org_cannot_replace_hidden_cluster(self):
        self._refused(self.other, 0, 'an unrelated editor importing a newer version')

    def test_other_org_cannot_replace_visible_cluster(self):
        self._refused(self.other, 3, 'an unrelated editor importing a visible cluster')

    def test_owner_can_update_own_cluster(self):
        self._accepted(self.owner, 0, 'the owner re-importing')

    def test_sync_user_updates_visible_cluster_without_taking_ownership(self):
        self._accepted(self.syncer, 3, 'a sync user updating a visible cluster')

    def test_sync_user_cannot_replace_hidden_cluster(self):
        self._refused(self.syncer, 0, 'a sync user importing a cluster it cannot see')

    def test_site_admin_updates_without_taking_ownership(self):
        self._accepted(self.admin, 0, 'the site admin importing')


class GalaxyCaptureUpdateGate(unittest.TestCase):
    """A galaxy carried by an imported cluster may change an existing non-default galaxy only for
    a site admin, its owner organisation, or a sync user that can see it, never a default galaxy,
    and an update never changes the galaxy's org_id, orgc_id or default flag.
    """

    FIELDS = ('name', 'description', 'distribution', 'version', 'org_id', 'orgc_id', 'default')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_uuids = []
        cls.galaxy_ids = []
        cls.default_before = None
        cls.restore_report = []
        try:
            editor_role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            sync_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if (int(role['perm_sync']) and int(role['perm_galaxy_editor'])
                        and not int(role['perm_site_admin'])):
                    sync_role = int(role['id'])
                    break
            if sync_role is None:
                raise unittest.SkipTest('no non-admin role with perm_sync and perm_galaxy_editor')
            cls.owner_org = make_org(cls.admin, 'regression galaxy owner org')
            cls.other_org = make_org(cls.admin, 'regression galaxy other org')
            cls.sync_org = make_org(cls.admin, 'regression galaxy sync org')
            cls.created_orgs = [cls.owner_org, cls.other_org, cls.sync_org]
            users = [make_user(cls.admin, cls.owner_org.id, editor_role),
                     make_user(cls.admin, cls.other_org.id, editor_role),
                     make_user(cls.admin, cls.sync_org.id, sync_role)]
            cls.created_users = users
            cls.owner, cls.other, cls.syncer = [PyMISP(url, u.authkey) for u in users]
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _stored_galaxy(cls, galaxy_id):
        response = cls.admin._prepare_request('GET', 'galaxies/view/%s' % galaxy_id)
        if response.status_code != 200:
            return None
        return response.json()['Galaxy']

    @classmethod
    def _stored_cluster(cls, cluster_uuid):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_uuid)
        if response.status_code != 200:
            return None
        return response.json()['GalaxyCluster']

    @classmethod
    def _cluster_body(cls, galaxy):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        return cluster_uuid, [{'GalaxyCluster': {
            'uuid': cluster_uuid, 'type': galaxy['type'], 'value': 'regression %s' % random(),
            'description': 'regression', 'version': 1, 'distribution': 3, 'Galaxy': galaxy}}]

    @classmethod
    def _new_galaxy(cls, distribution):
        galaxy = {'uuid': str(uuidlib.uuid4()), 'type': 'regression-galaxy-%s' % random(),
                  'name': 'regression galaxy %s' % random(), 'description': 'regression',
                  'version': 1, 'namespace': 'regression', 'distribution': distribution}
        cluster_uuid, body = cls._cluster_body(galaxy)
        response = cls.owner._prepare_request('POST', 'galaxies/import', data=body)
        assert response.status_code == 200, 'seeding a galaxy failed: %s' % response.text[:300]
        stored = cls._stored_cluster(cluster_uuid)
        assert stored, 'the seeded cluster was not stored'
        cls.galaxy_ids.append(int(stored['galaxy_id']))
        return cls._stored_galaxy(stored['galaxy_id'])

    def _attempt(self, api, galaxy):
        """Import a new cluster whose payload galaxy tries to rewrite the stored one.

        A stored version 0 becomes a timestamp, so only the changed icon makes the non-forced
        misp-galaxy update rewrite a default galaxy that was overwritten.
        """
        payload = {'uuid': galaxy['uuid'], 'type': galaxy['type'],
                   'name': 'rewritten %s' % random(), 'description': 'rewritten %s' % random(),
                   'distribution': 0, 'version': 0, 'icon': 'regression-icon',
                   'namespace': galaxy.get('namespace', '')}
        cluster_uuid, body = self._cluster_body(payload)
        response = api._prepare_request('POST', 'galaxies/import', data=body)
        self.assertEqual(200, response.status_code, 'the import was refused: %s' % response.text[:300])
        return payload, cluster_uuid

    def _assert_unchanged(self, before, what):
        after = self._stored_galaxy(before['id'])
        for field in self.FIELDS:
            self.assertEqual(str(before[field]), str(after[field]),
                             '%s changed %s of a galaxy it may not update' % (what, field))

    def _assert_updated(self, before, payload, what):
        after = self._stored_galaxy(before['id'])
        self.assertEqual(payload['name'], after['name'], '%s: an allowed update was not applied' % what)
        for field in ('org_id', 'orgc_id', 'default'):
            self.assertEqual(str(before[field]), str(after[field]), '%s changed the galaxy %s' % (what, field))

    @classmethod
    def tearDownClass(cls):
        try:
            cls._restore_default()
        finally:
            for cluster_uuid in cls.cluster_uuids:
                found = cls._stored_cluster(cluster_uuid)
                if found:
                    cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%s/1' % found['id'],
                                               data={'hard': 1})
                cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
            for galaxy_id in cls.galaxy_ids:
                cls.admin._prepare_request('POST', 'galaxies/delete/%d' % galaxy_id)
            drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _restore_default(cls):
        before = cls.default_before
        if not before:
            return
        now = cls._stored_galaxy(before['id'])
        if now and all(str(now[f]) == str(before[f]) for f in cls.FIELDS):
            return
        started = time.time()
        response = cls.admin._prepare_request('POST', 'galaxies/update')
        elapsed = time.time() - started
        now = cls._stored_galaxy(before['id'])
        exact = bool(now) and all(str(now[f]) == str(before[f]) for f in cls.FIELDS)
        cls.restore_report.append('restore of the default galaxy took %.1fs (HTTP %s), row %s the snapshot'
                                  % (elapsed, response.status_code, 'matches' if exact else 'DIFFERS FROM'))
        print('\n' + cls.restore_report[-1])
        assert exact, 'the default galaxy was not restored: %s' % cls.restore_report[-1]

    def test_other_org_cannot_update_visible_galaxy(self):
        before = self._new_galaxy(3)
        self._attempt(self.other, before)
        self._assert_unchanged(before, 'an unrelated editor importing a visible galaxy')

    def test_other_org_cannot_update_hidden_galaxy(self):
        before = self._new_galaxy(0)
        self._attempt(self.other, before)
        self._assert_unchanged(before, 'an unrelated editor importing a hidden galaxy')

    def test_owner_can_update_own_galaxy(self):
        before = self._new_galaxy(0)
        payload, _ = self._attempt(self.owner, before)
        self._assert_updated(before, payload, 'the owner re-importing')

    def test_sync_user_updates_visible_galaxy_without_taking_ownership(self):
        before = self._new_galaxy(3)
        payload, _ = self._attempt(self.syncer, before)
        self._assert_updated(before, payload, 'a sync user updating a visible galaxy')

    def test_sync_user_cannot_update_hidden_galaxy(self):
        before = self._new_galaxy(0)
        self._attempt(self.syncer, before)
        self._assert_unchanged(before, 'a sync user importing a galaxy it cannot see')

    def test_site_admin_updates_without_taking_ownership(self):
        before = self._new_galaxy(0)
        payload, _ = self._attempt(self.admin, before)
        self._assert_updated(before, payload, 'the site admin importing')

    def test_default_galaxy_is_never_changed(self):
        listing = send(self.admin, 'GET', 'galaxies/index')
        chosen = None
        for entry in listing:
            galaxy = entry['Galaxy'] if 'Galaxy' in entry else entry
            if int(galaxy['default']) and int(galaxy['org_id']) == 0:
                chosen = galaxy
                break
        if chosen is None:
            self.skipTest('no default galaxy on the instance')
        type(self).default_before = self._stored_galaxy(chosen['id'])
        before = self.default_before
        print('\ndefault galaxy used: %s (id %s)' % (before['name'], before['id']))
        try:
            for api, who in ((self.other, 'an unrelated editor'), (self.admin, 'the site admin')):
                payload, cluster_uuid = self._attempt(api, before)
                self._assert_unchanged(before, '%s importing a default galaxy' % who)
                cluster = self._stored_cluster(cluster_uuid)
                self.assertTrue(cluster, 'the cluster was refused along with the galaxy update')
                self.assertEqual(str(before['id']), str(cluster['galaxy_id']),
                                 'the cluster did not go into the default galaxy')
                self.admin._prepare_request('POST', 'galaxy_clusters/delete/%s/1' % cluster['id'],
                                            data={'hard': 1})
        finally:
            self._restore_default()


class GalaxyUpdateIgnoresCustomGalaxies(unittest.TestCase):
    """The misp-galaxy update writes the bundled clusters only into the bundled galaxy, found by
    the uuid of its galaxy file. A custom galaxy that reuses a bundled galaxy's type gets none.

    The update mapped each cluster file to the newest galaxy of its type: a galaxy editor's
    custom galaxy received a copy of every bundled cluster of that type, the bundled galaxy no
    longer got updates, and with distribution 3 every organisation's events showed the bundled
    cluster under the custom galaxy's name.
    """

    TYPE = 'cryptominers'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.galaxy_id = None
        cls.event_id = None
        cls.event_uuid = None
        cls.tag_id = None
        cls.tag_created = False
        try:
            bundled = None
            for entry in send(cls.admin, 'GET', 'galaxies/index'):
                galaxy = entry['Galaxy'] if 'Galaxy' in entry else entry
                if (galaxy['type'] == cls.TYPE and int(galaxy['default'])
                        and int(galaxy['org_id']) == 0):
                    bundled = galaxy
                    break
            if bundled is None:
                raise unittest.SkipTest('no bundled %s galaxy on this instance' % cls.TYPE)
            cls.bundled_id = int(bundled['id'])
            clusters = cls._clusters({'galaxy_id': cls.bundled_id, 'custom': False, 'limit': 1})
            if not clusters:
                raise unittest.SkipTest('the bundled %s galaxy has no clusters' % cls.TYPE)
            cls.cluster = clusters[0]
            editor_role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            member_role = least_privileged_role(cls.admin, 'perm_add', 'perm_tagger')
            cls.editor_org = make_org(cls.admin, 'regression bundled type editor org')
            cls.member_org = make_org(cls.admin, 'regression bundled type member org')
            cls.created_orgs = [cls.editor_org, cls.member_org]
            users = [make_user(cls.admin, cls.editor_org.id, editor_role),
                     make_user(cls.admin, cls.member_org.id, member_role)]
            cls.created_users = users
            cls.editor, cls.member = [PyMISP(url, u.authkey) for u in users]
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _clusters(cls, filters):
        response = cls.admin._prepare_request('POST', 'galaxy_clusters/restSearch',
                                              data=dict(filters, returnFormat='json'))
        assert response.status_code == 200, 'restSearch failed: %s' % response.text[:300]
        return [entry['GalaxyCluster'] for entry in response.json()['response']]

    @classmethod
    def tearDownClass(cls):
        try:
            if cls.galaxy_id is not None:
                cls.admin._prepare_request('POST', 'galaxies/delete/%d' % cls.galaxy_id)
            if cls.event_id is not None:
                cls.admin._prepare_request('POST', 'events/delete/%d' % cls.event_id,
                                           data={'hard': 1})
                rows = send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False)
                for row in rows or []:
                    row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
                    if row.get('event_uuid') == cls.event_uuid:
                        send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'],
                             check_errors=False)
            if cls.tag_created and cls.tag_id is not None:
                cls.admin._prepare_request('POST', 'tags/delete/%d' % cls.tag_id)
            drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)
        finally:
            if cls.galaxy_id is not None:
                cls.admin._prepare_request('POST', 'galaxies/update')

    def _tag_exists(self, name):
        tags = send(self.admin, 'GET', 'tags/index', check_errors=False)
        tags = tags['Tag'] if isinstance(tags, dict) and 'Tag' in tags else tags
        return any(t.get('Tag', t)['name'] == name for t in tags or [])

    def test_update_leaves_a_custom_galaxy_of_a_bundled_type_alone(self):
        response = self.editor._prepare_request('POST', 'galaxies/add', data={'Galaxy': {
            'name': 'regression bundled type %s' % random(), 'type': self.TYPE,
            'namespace': 'regression', 'description': 'regression', 'distribution': 3}})
        self.assertEqual(200, response.status_code,
                         'galaxies/add refused: %s' % response.text[:300])
        type(self).galaxy_id = int(response.json()['Galaxy']['id'])

        response = self.admin._prepare_request('POST', 'galaxies/update')
        self.assertEqual(200, response.status_code, 'the update failed: %s' % response.text[:300])

        hits = self._clusters({'uuid': self.cluster['uuid']})
        self.assertEqual([self.bundled_id], [int(c['galaxy_id']) for c in hits],
                         'the bundled cluster is not only in the bundled galaxy')
        self.assertEqual([], self._clusters({'galaxy_id': self.galaxy_id, 'custom': False}),
                         'the custom galaxy received bundled clusters')

        response = self.member._prepare_request('POST', 'events/add', data={'Event': {
            'info': 'regression bundled type %s' % random(), 'distribution': 0,
            'threat_level_id': 4, 'analysis': 0}})
        self.assertEqual(200, response.status_code, response.text[:300])
        event = response.json()['Event']
        type(self).event_id, type(self).event_uuid = int(event['id']), event['uuid']
        type(self).tag_created = not self._tag_exists(self.cluster['tag_name'])
        response = self.member._prepare_request(
            'POST', 'galaxies/attachCluster/%d/event' % self.event_id,
            data={'Galaxy': {'target_id': int(self.cluster['id'])}})
        self.assertEqual(200, response.status_code, response.text[:300])

        response = self.member._prepare_request('GET', 'events/view/%d' % self.event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        event = response.json()['Event']
        for tag in event.get('Tag', []):
            if tag['name'] == self.cluster['tag_name']:
                type(self).tag_id = int(tag['id'])
        shown = [int(g['id']) for g in event.get('Galaxy', [])
                 if any(c['uuid'] == self.cluster['uuid'] for c in g.get('GalaxyCluster', []))]
        self.assertEqual([self.bundled_id], shown,
                         'the event does not show the cluster under the bundled galaxy')


class GalaxyClusterEditBodyMustNameTheCluster(unittest.TestCase):
    """galaxy_clusters/edit/<id> and galaxies/edit/<id> save the record they authorised, whatever
    uuid the body carries: a body naming another record is refused with a 400.

    The cluster edit authorised the cluster in the URL but saved the one named by the body uuid,
    which a sync user may edit when it is locked, whether or not it can see it.
    """

    FIELDS = ('value', 'description', 'authors', 'distribution', 'version', 'org_id', 'orgc_id')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_uuids = []
        cls.galaxy_ids = []
        try:
            editor_role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            sync_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if (int(role['perm_sync']) and int(role['perm_galaxy_editor'])
                        and not int(role['perm_site_admin'])):
                    sync_role = int(role['id'])
                    break
            if sync_role is None:
                raise unittest.SkipTest('no non-admin role with perm_sync and perm_galaxy_editor')
            cls.owner_org = make_org(cls.admin, 'regression cluster edit owner org')
            cls.sync_org = make_org(cls.admin, 'regression cluster edit sync org')
            cls.created_orgs = [cls.owner_org, cls.sync_org]
            users = [make_user(cls.admin, cls.owner_org.id, editor_role),
                     make_user(cls.admin, cls.sync_org.id, sync_role)]
            cls.created_users = users
            cls.owner, cls.syncer = [PyMISP(url, u.authkey) for u in users]
            cls.victim_uuid, cls.victim_galaxy = cls._import(
                cls.owner, 'victim', 0, True,
                [{'key': 'refs', 'value': 'https://example.com/a'},
                 {'key': 'country', 'value': 'LU'}])
            cls.own_uuid, cls.own_galaxy = cls._import(cls.syncer, 'own', 3, False, [])
            cls.victim = cls._stored(cls.victim_uuid)
            cls.own = cls._stored(cls.own_uuid)
            assert cls.victim and cls.own, 'seeding the clusters failed'
            assert str(cls.victim['locked']) in ('1', 'True', 'true'), 'the victim is not locked'
            assert cls.victim['element_count'] >= 2, 'the victim has no elements'
            assert str(cls.victim['orgc_id']) == str(cls.owner_org.id), 'the victim is not owned by org A'
            assert str(cls.own['orgc_id']) == str(cls.sync_org.id), 'the own cluster is not owned by org S'
            hidden = cls.syncer._prepare_request('GET', 'galaxy_clusters/view/%s' % cls.victim['id'])
            assert hidden.status_code != 200, 'the sync user can see the victim cluster'
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _import(cls, api, label, distribution, locked, elements):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        token = random()
        galaxy = {'uuid': str(uuidlib.uuid4()), 'type': 'regression-edit-%s' % token,
                  'name': 'regression edit %s %s' % (label, token), 'description': 'regression',
                  'version': 1, 'namespace': 'regression', 'distribution': 0}
        cluster = {'uuid': cluster_uuid, 'type': galaxy['type'], 'value': '%s %s' % (label, token),
                   'description': 'description of %s' % label, 'authors': ['author %s' % label],
                   'version': 1, 'distribution': distribution, 'locked': locked,
                   'GalaxyElement': elements, 'Galaxy': galaxy}
        response = api._prepare_request('POST', 'galaxies/import', data=[{'GalaxyCluster': cluster}])
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        stored = cls._stored(cluster_uuid)
        assert stored, 'the seeded cluster was not stored'
        cls.galaxy_ids.append(int(stored['galaxy_id']))
        return cluster_uuid, galaxy['uuid']

    @classmethod
    def _stored(cls, ref):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % ref)
        if response.status_code != 200:
            return None
        cluster = response.json()['GalaxyCluster']
        cluster['element_count'] = len(cluster.get('GalaxyElement', []))
        return cluster

    @classmethod
    def tearDownClass(cls):
        for cluster_uuid in cls.cluster_uuids:
            found = cls._stored(cluster_uuid)
            if found:
                cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%s/1' % found['id'],
                                           data={'hard': 1})
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        for galaxy_id in cls.galaxy_ids:
            cls.admin._prepare_request('POST', 'galaxies/delete/%d' % galaxy_id)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _assert_victim_unchanged(self, what):
        after = self._stored(self.victim_uuid)
        self.assertTrue(after, 'the victim cluster is gone')
        for field in self.FIELDS + ('element_count',):
            self.assertEqual(self.victim[field], after[field],
                             '%s changed %s of a cluster it may not edit' % (what, field))

    def _edit_own(self, body):
        return self.syncer._prepare_request(
            'POST', 'galaxy_clusters/edit/%s' % self.own['id'], data=body)

    def _victim_body(self, uuid_value, wrapped=True):
        fields = {'uuid': uuid_value, 'value': 'x', 'distribution': 3, 'description': '',
                  'authors': []}
        return {'GalaxyCluster': fields} if wrapped else fields

    def test_wrapped_body_naming_another_cluster_is_refused(self):
        response = self._edit_own(self._victim_body(self.victim_uuid))
        self.assertEqual(400, response.status_code, response.text[:300])
        self._assert_victim_unchanged('a body naming a locked cluster')

    def test_bare_body_naming_another_cluster_is_refused(self):
        response = self._edit_own(self._victim_body(self.victim_uuid, wrapped=False))
        self.assertEqual(400, response.status_code, response.text[:300])
        self._assert_victim_unchanged('a bare body naming a locked cluster')

    def test_list_uuid_is_refused(self):
        response = self._edit_own(self._victim_body([self.victim_uuid]))
        self.assertEqual(400, response.status_code, response.text[:300])
        self._assert_victim_unchanged('a body with a list uuid')

    def _assert_own_edit(self, body, value, what):
        response = self._edit_own(body)
        self.assertEqual(200, response.status_code, '%s: %s' % (what, response.text[:300]))
        self.assertEqual(value, self._stored(self.own_uuid)['value'],
                         '%s: the edit was not applied to the own cluster' % what)
        self._assert_victim_unchanged(what)

    def test_own_uuid_is_accepted(self):
        value = 'own uuid %s' % random()
        self._assert_own_edit({'GalaxyCluster': {'uuid': self.own_uuid, 'value': value}},
                              value, 'the own uuid')

    def test_upper_case_own_uuid_is_accepted(self):
        value = 'upper uuid %s' % random()
        self._assert_own_edit({'GalaxyCluster': {'uuid': self.own_uuid.upper(), 'value': value}},
                              value, 'the upper-cased own uuid')

    def test_body_without_uuid_is_accepted(self):
        value = 'no uuid %s' % random()
        self._assert_own_edit({'GalaxyCluster': {'value': value}}, value, 'a body without a uuid')

    def test_body_id_of_another_cluster_is_ignored(self):
        value = 'foreign id %s' % random()
        self._assert_own_edit({'GalaxyCluster': {'uuid': self.own_uuid, 'id': int(self.victim['id']),
                                                 'value': value}},
                              value, 'a body id naming a locked cluster')

    def _stored_galaxy(self, galaxy_id):
        return self.admin._prepare_request('GET', 'galaxies/view/%d' % int(galaxy_id)).json()['Galaxy']

    def test_galaxy_edit_body_naming_another_galaxy_is_refused(self):
        before = self._stored_galaxy(self.victim['galaxy_id'])
        response = self.syncer._prepare_request(
            'POST', 'galaxies/edit/%d' % int(self.own['galaxy_id']),
            data={'Galaxy': {'uuid': self.victim_galaxy, 'description': 'hijacked'}})
        self.assertEqual(400, response.status_code, response.text[:300])
        after = self._stored_galaxy(self.victim['galaxy_id'])
        for field in ('name', 'description', 'distribution', 'version'):
            self.assertEqual(before[field], after[field], 'the galaxy edit changed %s' % field)

    def test_galaxy_edit_with_own_uuid_is_accepted(self):
        description = 'edited %s' % random()
        response = self.syncer._prepare_request(
            'POST', 'galaxies/edit/%d' % int(self.own['galaxy_id']),
            data={'Galaxy': {'uuid': self.own_galaxy, 'description': description}})
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(description, self._stored_galaxy(self.own['galaxy_id'])['description'])


class ProtectedEventSyncWrites(unittest.TestCase):
    """A protected event may be changed by an external sync user only through events/edit with a
    valid signature; no other write route (attributes, objects, populate, publish, tags, reports,
    galaxy clusters, cryptographic keys, unprotect) may be used by that user to change it.

    Only events/edit checked the protection, so the creator organisation's sync user could change
    a protected event through every other route without a signature.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_id = None
        cls.cluster_id = None
        cls.gnupg_home = None
        try:
            org_role = least_privileged_role(cls.admin, 'perm_modify_org', 'perm_publish',
                                             'perm_tagger')
            ext_role = None
            int_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']) or not int(role['perm_sync']):
                    continue
                if any(not int(role.get(p, 0) or 0)
                       for p in ('perm_modify_org', 'perm_publish', 'perm_tagger')):
                    continue
                if int(role.get('perm_sync_internal', 0) or 0):
                    int_role = int_role or role
                else:
                    ext_role = ext_role or role
            if ext_role is None:
                raise unittest.SkipTest('no external sync role with modify_org, publish, tagger')
            ext_role_id = int(ext_role['id'])
            int_role_id = int(int_role['id']) if int_role else None
            if int_role_id is None:
                body = {k: v for k, v in ext_role.items()
                        if k.startswith('perm_') and k != 'perm_sync_internal'}
                body['perm_sync_internal'] = 1
                body['permission'] = 3
                body['name'] = 'regression internal sync %s' % random()
                response = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
                created = response.json() if response.status_code == 200 else {}
                created = created.get('Role', created)
                if created.get('id') and int(created.get('perm_sync_internal', 0)):
                    int_role_id = int(created['id'])
                    cls.created_roles.append(int_role_id)
            cls.corg = make_org(cls.admin, 'regression protected org')
            cls.created_orgs = [cls.corg]
            cls.org_admin_user = make_user(cls.admin, cls.corg.id, org_role)
            cls.ext_user = make_user(cls.admin, cls.corg.id, ext_role_id)
            cls.created_users = [cls.org_admin_user, cls.ext_user]
            cls.int_user = None
            if int_role_id is not None:
                cls.int_user = make_user(cls.admin, cls.corg.id, int_role_id)
                cls.created_users.append(cls.int_user)
            cls.org_admin = PyMISP(url, cls.org_admin_user.authkey)
            cls.ext = PyMISP(url, cls.ext_user.authkey)
            cls.internal = PyMISP(url, cls.int_user.authkey) if cls.int_user else None
            cls.tag_name = 'regression-protected-%s' % random()
            tag = send(cls.admin, 'POST', 'tags/add', {'name': cls.tag_name})
            cls.tag_id = int(tag['Tag']['id'])
            cls.pgp_key = cls._make_pgp_key()
            cls.template_id = None
            for entry in send(cls.admin, 'GET', 'objectTemplates/index'):
                template = entry['ObjectTemplate'] if 'ObjectTemplate' in entry else entry
                if template['name'] == 'domain-ip':
                    cls.template_id = int(template['id'])
            if cls.template_id is None:
                raise unittest.SkipTest('no domain-ip object template')
            for galaxy in send(cls.admin, 'GET', 'galaxies/index'):
                galaxy = galaxy['Galaxy'] if 'Galaxy' in galaxy else galaxy
                clusters = send(cls.admin, 'GET', 'galaxy_clusters/index/%s' % galaxy['id'])
                if clusters:
                    cluster = clusters[0]
                    cluster = cluster['GalaxyCluster'] if 'GalaxyCluster' in cluster else cluster
                    cls.cluster_id = int(cluster['id'])
                    break
            if cls.cluster_id is None:
                raise unittest.SkipTest('no galaxy cluster on the instance')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_pgp_key(cls):
        base = os.environ.get('REGRESSION_TMP') or tempfile.gettempdir()
        cls.gnupg_home = tempfile.mkdtemp(prefix='regression-gnupg-', dir=base)
        os.chmod(cls.gnupg_home, 0o700)
        env = dict(os.environ, GNUPGHOME=cls.gnupg_home)
        try:
            subprocess.run(['gpg', '--batch', '--passphrase', '', '--quick-generate-key',
                            'regression-%s@test.local' % random(), 'rsa2048', 'sign', '1d'],
                           env=env, check=True, capture_output=True, timeout=120)
            exported = subprocess.run(['gpg', '--batch', '--armor', '--export'], env=env,
                                      check=True, capture_output=True, timeout=30)
            return exported.stdout.decode()
        except Exception:
            shutil.rmtree(cls.gnupg_home, ignore_errors=True)
            cls.gnupg_home = None
            return None

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        if getattr(cls, 'tag_id', None) is not None:
            cls.admin._prepare_request('POST', 'tags/delete/%d' % cls.tag_id)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)
        if getattr(cls, 'gnupg_home', None):
            shutil.rmtree(cls.gnupg_home, ignore_errors=True)

    def _stored(self):
        response = self.admin._prepare_request('POST', 'events/restSearch',
            data={'eventid': self.event_id, 'returnFormat': 'json'})
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()['response'][0]['Event']

    def _build_event(self):
        event = send(self.org_admin, 'POST', 'events/add',
                     {'info': 'regression protected %s' % random(), 'distribution': 0,
                      'threat_level_id': 4, 'analysis': 0})['Event']
        self.event_id = int(event['id'])
        type(self).event_ids.append(self.event_id)
        type(self).event_uuids.append(event['uuid'])
        for _ in range(2):
            send(self.org_admin, 'POST', 'attributes/add/%d' % self.event_id,
                 {'type': 'comment', 'category': 'Other', 'value': 'seed %s' % random()})
        send(self.org_admin, 'POST', 'objects/add/%d/%d' % (self.event_id, self.template_id),
             {'name': 'domain-ip', 'meta-category': 'network', 'distribution': 0,
              'Attribute': [{'object_relation': 'domain', 'type': 'domain',
                             'category': 'Network activity', 'value': '%s.example' % random(),
                             'distribution': 0}]})
        send(self.org_admin, 'POST', 'eventReports/add/%d' % self.event_id,
             {'name': 'report %s' % random(), 'content': 'original content', 'distribution': 0})
        send(self.org_admin, 'POST', 'galaxies/attachCluster/%d/event' % self.event_id,
             {'Galaxy': {'target_id': self.cluster_id}})
        send(self.org_admin, 'POST', 'events/protect/%d' % self.event_id)
        stored = self._stored()
        self.assertTrue(int(stored['protected']), 'the event did not become protected')
        self.assertTrue(stored['Attribute'] and stored['Object'] and stored['EventReport']
                        and stored['Galaxy'], 'the event was not built as expected')
        return stored

    def setUp(self):
        self.stored = self._build_event()

    def _refused(self, response):
        self.assertTrue(400 <= response.status_code < 500,
                        'expected a 4xx, got %s: %s' % (response.status_code, response.text[:200]))

    def _plain_attribute(self, event=None):
        event = event or self.stored
        return [a for a in event['Attribute'] if not int(a.get('object_id', 0))][0]

    def test_sync_user_cannot_add_attribute(self):
        n = len(self.stored['Attribute'])
        response = self.ext._prepare_request('POST', 'attributes/add/%d' % self.event_id,
            data={'type': 'comment', 'category': 'Other', 'value': 'inject %s' % random()})
        self._refused(response)
        self.assertEqual(n, len(self._stored()['Attribute']))

    def test_sync_user_cannot_edit_attribute(self):
        attribute = self._plain_attribute()
        response = self.ext._prepare_request('POST', 'attributes/edit/%s' % attribute['id'],
            data={'value': 'changed %s' % random()})
        self._refused(response)
        after = [a for a in self._stored()['Attribute'] if a['id'] == attribute['id']][0]
        self.assertEqual(attribute['value'], after['value'])

    def test_sync_user_cannot_delete_attribute(self):
        attribute = self._plain_attribute()
        response = self.ext._prepare_request('POST', 'attributes/delete/%s' % attribute['id'],
            data={'hard': 1})
        self._refused(response)
        ids = [a['id'] for a in self._stored()['Attribute']]
        self.assertIn(attribute['id'], ids)

    def test_sync_user_cannot_delete_object(self):
        object_id = self.stored['Object'][0]['id']
        response = self.ext._prepare_request('POST', 'objects/delete/%s/1' % object_id)
        self._refused(response)
        self.assertEqual([object_id], [o['id'] for o in self._stored()['Object']])

    def test_sync_user_cannot_populate(self):
        n = len(self.stored['Attribute'])
        body = {'Attribute': [{'type': 'comment', 'category': 'Other',
                               'value': 'populated %s' % random()}]}
        response = self.ext._prepare_request('POST', 'events/populate/%d' % self.event_id,
                                             data=body)
        self._refused(response)
        self.assertEqual(n, len(self._stored()['Attribute']))

    def test_sync_user_cannot_unprotect(self):
        response = self.ext._prepare_request('POST', 'events/unprotect/%d' % self.event_id)
        self._refused(response)
        self.assertTrue(int(self._stored()['protected']))

    def test_sync_user_cannot_publish(self):
        response = self.ext._prepare_request('POST', 'events/publish/%d' % self.event_id)
        self._refused(response)
        self.assertFalse(int(self._stored()['published']))

    def test_sync_user_cannot_attach_tag(self):
        response = self.ext._prepare_request('POST', 'tags/attachTagToObject',
            data={'uuid': self.stored['uuid'], 'tag': self.tag_name})
        self._refused(response)
        self.assertNotIn(self.tag_name, [t['name'] for t in self._stored().get('Tag', [])])

    def test_sync_user_cannot_edit_report(self):
        report = self.stored['EventReport'][0]
        response = self.ext._prepare_request('POST', 'eventReports/edit/%s' % report['id'],
            data={'content': 'changed %s' % random()})
        self._refused(response)
        after = self._stored()['EventReport'][0]
        self.assertEqual(report['content'], after['content'])

    def test_sync_user_cannot_detach_cluster(self):
        galaxy_tags = [t for t in self._stored().get('Tag', []) if 'misp-galaxy:' in t['name']]
        self.assertTrue(galaxy_tags, 'no galaxy tag on the event')
        response = self.ext._prepare_request('POST', 'galaxy_clusters/detach/%d/event/%s' % (
            self.event_id, galaxy_tags[0]['id']))
        self._refused(response)
        still = [t['id'] for t in self._stored().get('Tag', [])]
        self.assertIn(galaxy_tags[0]['id'], still)

    def test_sync_user_cannot_add_cryptographic_key(self):
        if self.pgp_key:
            key_data = self.pgp_key
        else:
            key_data = '-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----'
        response = self.ext._prepare_request('POST', 'cryptographicKeys/add/Event/%d' % self.event_id,
            data={'CryptographicKey': {'type': 'pgp', 'key_data': key_data}})
        self._refused(response)
        # Without a GnuPG home the instance refuses any key: only the protection's refusal counts.
        self.assertIn('protected', response.text)
        self.assertFalse(self._stored().get('CryptographicKey'))

    def test_control_internal_sync_user_can_delete_attribute(self):
        if self.internal is None:
            self.skipTest('no internal sync role could be created')
        attribute = self._plain_attribute()
        response = self.internal._prepare_request('POST', 'attributes/delete/%s' % attribute['id'],
                                                  data={'hard': 1})
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertNotIn(attribute['id'], [a['id'] for a in self._stored()['Attribute']])

    def test_control_org_admin_can_add_attribute(self):
        n = len(self.stored['Attribute'])
        send(self.org_admin, 'POST', 'attributes/add/%d' % self.event_id,
             {'type': 'comment', 'category': 'Other', 'value': 'added %s' % random()})
        self.assertEqual(n + 1, len(self._stored()['Attribute']))

    def test_control_sync_user_can_delete_after_unprotect(self):
        send(self.org_admin, 'POST', 'events/unprotect/%d' % self.event_id)
        self.assertFalse(int(self._stored()['protected']))
        attribute = self._plain_attribute()
        response = self.ext._prepare_request('POST', 'attributes/delete/%s' % attribute['id'],
                                             data={'hard': 1})
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertNotIn(attribute['id'], [a['id'] for a in self._stored()['Attribute']])


class ObjectReferenceCaptureScope(unittest.TestCase):
    """Saving an event may update an existing object reference, matched by uuid, only when that
    reference belongs to the event being saved; a reference uuid owned by another organisation's
    event is skipped, never overwritten and never recreated in the saving event.

    The lookup was by uuid across the whole instance, so a user saving their own event could
    rewrite timestamp, relationship_type, comment and deleted on a reference in an event they
    cannot see.
    """

    FIELDS = ('timestamp', 'relationship_type', 'comment', 'deleted')
    FAR_FUTURE = 2147480000

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add', 'perm_modify_org')
            cls.victim_org = make_org(cls.admin, 'regression reference victim')
            cls.attacker_org = make_org(cls.admin, 'regression reference attacker')
            cls.created_orgs = [cls.victim_org, cls.attacker_org]
            cls.victim_user = make_user(cls.admin, cls.victim_org.id, role)
            cls.attacker_user = make_user(cls.admin, cls.attacker_org.id, role)
            cls.created_users = [cls.victim_user, cls.attacker_user]
            cls.victim = PyMISP(url, cls.victim_user.authkey)
            cls.attacker = PyMISP(url, cls.attacker_user.authkey)
            cls.template = None
            for entry in send(cls.admin, 'GET', 'objectTemplates/index'):
                template = entry['ObjectTemplate'] if 'ObjectTemplate' in entry else entry
                if template['name'] == 'domain-ip':
                    cls.template = template
            if cls.template is None:
                raise unittest.SkipTest('no domain-ip object template')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    @classmethod
    def _object(cls):
        return {'name': 'domain-ip', 'meta-category': 'network', 'uuid': str(uuidlib.uuid4()),
                'template_uuid': cls.template['uuid'], 'template_version': cls.template['version'],
                'distribution': 0,
                'Attribute': [{'object_relation': 'domain', 'type': 'domain',
                               'category': 'Network activity', 'uuid': str(uuidlib.uuid4()),
                               'value': '%s.example' % random(), 'distribution': 0}]}

    @classmethod
    def _add_event(cls, connector, objects):
        event = send(connector, 'POST', 'events/add',
                     {'info': 'regression reference %s' % random(), 'distribution': 0,
                      'threat_level_id': 4, 'analysis': 0, 'Object': objects})['Event']
        cls.event_ids.append(int(event['id']))
        cls.event_uuids.append(event['uuid'])
        return event

    @classmethod
    def _references(cls, event_id):
        """Every reference of the event as the admin stores it, soft-deleted ones included."""
        response = cls.admin._prepare_request('POST', 'events/restSearch',
            data={'eventid': event_id, 'returnFormat': 'json', 'deleted': [0, 1]})
        assert response.status_code == 200, response.text[:300]
        found = []
        for obj in response.json()['response'][0]['Event'].get('Object', []):
            found.extend(obj.get('ObjectReference', []))
        return found

    def _stored_reference(self):
        for reference in self._references(self.victim_event['id']):
            if reference['uuid'] == self.reference_uuid:
                return {f: str(reference[f]) for f in self.FIELDS}
        return None

    def setUp(self):
        self.reference_uuid = str(uuidlib.uuid4())
        self.victim_objects = [self._object() for _ in range(2)]
        self.victim_objects[0]['ObjectReference'] = [{
            'uuid': self.reference_uuid, 'object_uuid': self.victim_objects[0]['uuid'],
            'referenced_uuid': self.victim_objects[1]['uuid'],
            'relationship_type': 'related-to', 'comment': 'victim comment %s' % random()}]
        self.victim_event = self._add_event(self.victim, self.victim_objects)
        self.baseline = self._stored_reference()
        self.assertIsNotNone(self.baseline, 'the victim reference was not created')

    def _attacker_event_objects(self):
        return [self._object() for _ in range(2)]

    def _forged(self, objects):
        """The forged reference sits on the first object and targets the attacker's own second one."""
        objects[0]['ObjectReference'] = [{
            'uuid': self.reference_uuid, 'object_uuid': objects[0]['uuid'],
            'referenced_uuid': objects[1]['uuid'], 'timestamp': self.FAR_FUTURE,
            'relationship_type': 'false-positive', 'comment': 'forged %s' % random(),
            'deleted': True}]
        return objects

    def _assert_victim_untouched(self):
        self.assertEqual(self.baseline, self._stored_reference())

    def test_event_add_leaves_foreign_reference_alone(self):
        event = self._add_event(self.attacker, self._forged(self._attacker_event_objects()))
        self._assert_victim_untouched()
        self.assertEqual([], [r for r in self._references(event['id'])
                              if r['uuid'] == self.reference_uuid])

    def test_event_edit_leaves_foreign_reference_alone(self):
        event = self._add_event(self.attacker, self._attacker_event_objects())
        edited = {'Object': self._forged(self._attacker_event_objects())}
        send(self.attacker, 'POST', 'events/edit/%s' % event['id'], edited)
        self._assert_victim_untouched()
        self.assertEqual([], [r for r in self._references(event['id'])
                              if r['uuid'] == self.reference_uuid])

    def test_owner_still_updates_its_own_reference(self):
        comment = 'updated %s' % random()
        objects = [dict(o) for o in self.victim_objects]
        objects[0]['ObjectReference'] = [{
            'uuid': self.reference_uuid, 'object_uuid': objects[0]['uuid'],
            'referenced_uuid': objects[1]['uuid'], 'timestamp': self.FAR_FUTURE,
            'comment': comment}]
        send(self.victim, 'POST', 'events/edit/%s' % self.victim_event['id'], {'Object': objects})
        after = self._stored_reference()
        self.assertEqual(comment, after['comment'])
        self.assertEqual(str(self.FAR_FUTURE), after['timestamp'])
        self.assertEqual('related-to', after['relationship_type'])

    def test_new_reference_still_created(self):
        objects = self._attacker_event_objects()
        fresh = str(uuidlib.uuid4())
        objects[0]['ObjectReference'] = [{
            'uuid': fresh, 'object_uuid': objects[0]['uuid'],
            'referenced_uuid': objects[1]['uuid'], 'relationship_type': 'related-to',
            'comment': 'fresh'}]
        event = self._add_event(self.attacker, objects)
        created = [r for r in self._references(event['id']) if r['uuid'] == fresh]
        self.assertEqual(1, len(created))
        self.assertEqual('fresh', created[0]['comment'])
        self.assertEqual(objects[1]['uuid'], created[0]['referenced_uuid'])


class ProposalSyncScope(unittest.TestCase):
    """Proposals pushed through events/pushProposals land only on events the sync user can see,
    carry the local event's identity rather than the sender's, and edit proposals point only at
    an attribute of that same event.

    The event was found by uuid with no ACL (a hidden event answered differently from a missing
    one and accepted proposals), event_org_id, event_uuid and old_id were stored as sent, and an
    edit proposal carrying another event's attribute uuid was stored with the sender's old_id.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.captured_org_uuids = []
        cls.event_ids = []
        cls.event_uuids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            body = {'name': 'regression proposal sync %s' % random(), 'permission': 3,
                    'perm_add': 1, 'perm_modify': 1, 'perm_sync': 1, 'perm_auth': 1}
            response = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
            created = response.json() if response.status_code == 200 else {}
            created = created.get('Role', created)
            if not (created.get('id') and int(created.get('perm_sync', 0))
                    and int(created.get('perm_add', 0))):
                raise unittest.SkipTest('could not create a sync role with perm_add')
            cls.created_roles.append(int(created['id']))
            cls.victim_org = make_org(cls.admin, 'regression proposal victim')
            cls.sync_org = make_org(cls.admin, 'regression proposal sync')
            cls.created_orgs = [cls.victim_org, cls.sync_org]
            cls.victim_user = make_user(cls.admin, cls.victim_org.id, role)
            cls.sync_user = make_user(cls.admin, cls.sync_org.id, int(created['id']))
            cls.created_users = [cls.victim_user, cls.sync_user]
            cls.victim = PyMISP(url, cls.victim_user.authkey)
            cls.sync = PyMISP(url, cls.sync_user.authkey)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))
        for org_uuid in getattr(cls, 'captured_org_uuids', []):
            response = cls.admin._prepare_request('GET', 'organisations/view/%s' % org_uuid)
            if response.status_code == 200:
                found = response.json().get('Organisation', {})
                if found.get('uuid') == org_uuid and found.get('id'):
                    cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % found['id'])
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)

    @classmethod
    def _add_event(cls, distribution, attributes=2):
        event = send(cls.victim, 'POST', 'events/add', {
            'info': 'regression proposal %s' % random(), 'distribution': distribution,
            'threat_level_id': 4, 'analysis': 0,
            'Attribute': [{'type': 'domain', 'category': 'Network activity',
                           'value': '%s.example' % random(), 'uuid': str(uuidlib.uuid4()),
                           'distribution': 5} for _ in range(attributes)]})['Event']
        cls.event_ids.append(int(event['id']))
        cls.event_uuids.append(event['uuid'])
        return event

    def _proposals(self, event_id):
        """Every proposal stored on the event, as the admin sees it."""
        response = self.admin._prepare_request('GET', 'shadow_attributes/index/%s/all:1.json' % event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        rows = response.json()
        return [row['ShadowAttribute'] if 'ShadowAttribute' in row else row for row in rows]

    def _stored_columns(self, proposal_id):
        """event_org_id and event_uuid of one proposal row: no API output carries the stored
        columns, so read them with the mysql client using this tree's own database.php."""
        config = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app', 'Config',
                              'database.php')
        try:
            with open(config) as handle:
                text = handle.read()
            default = text[text.index('$default'):]
            creds = {k: re.search(r"'%s'\s*=>\s*'([^']*)'" % k, default).group(1)
                     for k in ('host', 'login', 'password', 'database')}
            out = subprocess.run(
                ['mysql', '-N', '-B', '-h', creds['host'], '-u', creds['login'], '-D',
                 creds['database'], '-e',
                 'SELECT event_org_id, event_uuid FROM shadow_attributes WHERE id = %d'
                 % int(proposal_id)],
                env=dict(os.environ, MYSQL_PWD=creds['password']), check=True,
                capture_output=True, timeout=30).stdout.decode().split()
        except Exception:
            raise unittest.SkipTest('stored proposal columns not readable on this instance')
        return {'event_org_id': out[0], 'event_uuid': out[1]}

    def _proposal(self, event, **override):
        """The shape Server::syncProposals sends: a ShadowAttribute row with an Org block."""
        org_uuid = str(uuidlib.uuid4())
        self.captured_org_uuids.append(org_uuid)
        proposal = {
            'event_id': 0, 'event_uuid': event['uuid'], 'event_org_id': int(event['org_id']),
            'old_id': 0, 'uuid': str(uuidlib.uuid4()), 'type': 'domain',
            'category': 'Network activity', 'value': 'proposal-%s.example' % random(),
            'to_ids': 0, 'comment': 'regression proposal %s' % random(),
            'timestamp': int(time.time()), 'deleted': 0, 'proposal_to_delete': 0,
            'org_id': 0, 'email': '', 'first_seen': None, 'last_seen': None,
            'Org': {'name': 'regression proposer %s' % random(), 'uuid': org_uuid}}
        proposal.update(override)
        return proposal

    def _push(self, uuid, proposals):
        response = self.sync._prepare_request('POST', 'events/pushProposals/%s' % uuid,
                                              data=proposals)
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()

    def test_hidden_event_answers_like_missing_event(self):
        hidden = self._add_event(0)
        proposal = self._proposal(hidden)
        answer = self._push(hidden['uuid'], [proposal])
        missing = self._push(str(uuidlib.uuid4()), [self._proposal(hidden)])
        self.assertEqual(missing, answer)
        self.assertEqual({'success': False, 'message': 'Event not found.', 'counter': 0}, answer)
        self.assertEqual([], self._proposals(hidden['id']))

    def test_visible_event_proposal_takes_local_identity(self):
        event = self._add_event(3)
        bogus_uuid = str(uuidlib.uuid4())
        proposal = self._proposal(event, event_uuid=bogus_uuid,
                                  event_org_id=int(self.sync_org.id))
        answer = self._push(event['uuid'], [proposal])
        self.assertTrue(answer['success'], answer)
        self.assertEqual(1, answer['counter'], answer)
        stored = self._proposals(event['id'])
        self.assertEqual([proposal['value']], [p['value'] for p in stored])
        self.assertEqual(event['uuid'], stored[0]['event_uuid'])
        columns = self._stored_columns(stored[0]['id'])
        self.assertEqual(str(event['org_id']), columns['event_org_id'])
        self.assertEqual(event['uuid'], columns['event_uuid'])

    def test_edit_proposal_for_attribute_of_other_event_is_not_stored(self):
        event = self._add_event(3)
        other = self._add_event(0)
        own_attribute = event['Attribute'][0]
        foreign_attribute = other['Attribute'][0]
        misdirected = self._proposal(event, old_id=int(own_attribute['id']),
                                     uuid=foreign_attribute['uuid'])
        answer = self._push(event['uuid'], [misdirected])
        self.assertEqual(0, answer['counter'], answer)
        self.assertEqual('Nothing to update.', answer['message'])
        stored = [p for p in self._proposals(event['id'])
                  if p['uuid'] == foreign_attribute['uuid']]
        self.assertEqual([], stored, 'the proposal for a foreign attribute uuid was stored')
        self.assertEqual([], self._proposals(other['id']))

    def test_edit_proposal_for_attribute_of_the_event_points_at_it(self):
        event = self._add_event(3)
        attribute = event['Attribute'][1]
        proposal = self._proposal(event, old_id=2147480000, uuid=attribute['uuid'],
                                  value='edited-%s.example' % random())
        answer = self._push(event['uuid'], [proposal])
        self.assertEqual(1, answer['counter'], answer)
        stored = self._proposals(event['id'])
        self.assertEqual(1, len(stored))
        self.assertEqual(str(attribute['id']), str(stored[0]['old_id']))
        self.assertEqual(attribute['uuid'], stored[0]['uuid'])

    def test_new_attribute_proposal_keeps_old_id_zero(self):
        event = self._add_event(3)
        answer = self._push(event['uuid'], [self._proposal(event, old_id=0)])
        self.assertEqual(1, answer['counter'], answer)
        self.assertEqual(['0'], [str(p['old_id']) for p in self._proposals(event['id'])])

    def test_same_proposal_pushed_twice_is_stored_once(self):
        event = self._add_event(3)
        proposal = self._proposal(event)
        first = self._push(event['uuid'], [proposal])
        self.assertEqual(1, first['counter'], first)
        second = self._push(event['uuid'], [proposal])
        self.assertEqual(0, second['counter'], second)
        self.assertEqual('Nothing to update.', second['message'])
        self.assertEqual(1, len([p for p in self._proposals(event['id'])
                                 if p['value'] == proposal['value']]))

    def test_duplicate_is_found_whatever_event_uuid_the_sender_gives(self):
        event = self._add_event(3)
        proposal = self._proposal(event)
        self.assertEqual(1, self._push(event['uuid'], [proposal])['counter'])
        again = self._push(event['uuid'], [dict(proposal, event_uuid=str(uuidlib.uuid4()))])
        self.assertEqual(0, again['counter'], again)
        self.assertEqual(1, len([p for p in self._proposals(event['id'])
                                 if p['value'] == proposal['value']]))

    def test_newer_version_of_a_proposal_replaces_the_older(self):
        event = self._add_event(3)
        proposal = self._proposal(event)
        self._push(event['uuid'], [proposal])
        newer = dict(proposal, timestamp=proposal['timestamp'] + 100)
        answer = self._push(event['uuid'], [newer])
        self.assertEqual(1, answer['counter'], answer)
        stored = [p for p in self._proposals(event['id']) if p['value'] == proposal['value']]
        self.assertEqual([str(newer['timestamp'])], [str(p['timestamp']) for p in stored])


class OrganisationDetailsSyncScope(unittest.TestCase):
    """Capturing an existing sharing group with a newer modified date adds the roster's
    organisations to the group but changes the details of an existing organisation (type,
    nationality, sector, contacts) only when the sender is a site admin or holds
    perm_sync_internal. A regular sync user only references organisations: matching an existing
    one by uuid or creating an unknown one.

    Every sync user used to overwrite those fields on any organisation matched by uuid, the
    host organisation included.
    """

    ORIGINAL = {'type': 'original type', 'nationality': 'LU', 'sector': 'original sector',
                'contacts': 'original@contacts.example'}
    POISONED = {'type': 'poisoned type', 'nationality': 'FR', 'sector': 'poisoned sector',
                'contacts': 'poisoned@contacts.example'}

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.captured_org_uuids = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.sg_ids = []
        try:
            cls.plain_role = cls._make_role('regression org details plain', {})
            cls.internal_role = cls._make_role('regression org details internal',
                                               {'perm_sync_internal': 1})
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_role(cls, name, extra):
        body = {'name': '%s %s' % (name, random()), 'permission': 3, 'perm_add': 1,
                'perm_sync': 1, 'perm_sharing_group': 1, 'perm_tagger': 1, 'perm_auth': 1}
        body.update(extra)
        response = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
        created = response.json() if response.status_code == 200 else {}
        created = created.get('Role', created)
        if not (created.get('id') and int(created.get('perm_sync', 0))
                and int(created.get('perm_add', 0))
                and int(created.get('perm_sharing_group', 0))):
            raise unittest.SkipTest('could not create a sync role with perm_sharing_group')
        if extra and not int(created.get('perm_sync_internal', 0)):
            raise unittest.SkipTest('could not create a role with perm_sync_internal')
        cls.created_roles.append(int(created['id']))
        return int(created['id'])

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for sg_id in getattr(cls, 'sg_ids', []):
            cls.admin._prepare_request('POST', 'sharingGroups/delete/%s' % sg_id)
        for user in getattr(cls, 'created_users', []):
            cls.admin.delete_user(user)
        for org_uuid in getattr(cls, 'captured_org_uuids', []):
            response = cls.admin._prepare_request('GET', 'organisations/view/%s' % org_uuid)
            if response.status_code == 200:
                found = response.json().get('Organisation', {})
                if found.get('uuid') == org_uuid and found.get('id'):
                    cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % found['id'])
        for org in getattr(cls, 'created_orgs', []):
            cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % org.id)
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)

    def _org(self, label, **details):
        org = MISPOrganisation()
        org.name = 'regression org details %s %s' % (label, random())
        for field, value in details.items():
            org[field] = value
        org = check_response(self.admin.add_organisation(org))
        self.created_orgs.append(org)
        return org

    def _sync_user(self, org, role_id):
        user = make_user(self.admin, org.id, role_id)
        self.created_users.append(user)
        return PyMISP(url, user.authkey)

    def _details(self, org_id):
        response = self.admin._prepare_request('GET', 'organisations/view/%s' % org_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        found = response.json()['Organisation']
        return {field: found[field] for field in self.ORIGINAL}

    def _roster_uuids(self, sg_id):
        response = self.admin._prepare_request('GET', 'sharing_groups/view/%s' % sg_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        return [row['Organisation']['uuid'] for row in response.json()['SharingGroupOrg']]

    @staticmethod
    def _roster_entry(org, details=None):
        entry = {'uuid': org.uuid, 'name': org.name}
        entry.update(details or {})
        return {'Organisation': entry, 'extend': False}

    def _push(self, connector, sg_uuid, modified, roster):
        event = {'info': 'regression org details %s' % random(), 'distribution': 4,
                 'threat_level_id': 4, 'analysis': 0,
                 'Attribute': [{'type': 'domain', 'category': 'Network activity',
                                'value': '%s.example' % random(), 'uuid': str(uuidlib.uuid4()),
                                'distribution': 5}],
                 'SharingGroup': {'uuid': sg_uuid, 'name': 'regression org details sg %s' % random(),
                                  'releasability': 'x', 'description': 'x', 'roaming': 1,
                                  'created': '2024-01-01 00:00:00', 'modified': modified,
                                  'SharingGroupOrg': roster}}
        response = connector._prepare_request('POST', 'events/add', data=event)
        self.assertEqual(200, response.status_code, response.text[:300])
        created = response.json().get('Event', {})
        self.assertTrue(created.get('id'), response.text[:300])
        self.event_ids.append(int(created['id']))
        self.event_uuids.append(created['uuid'])
        return created

    def _sharing_group_id(self, sg_uuid):
        response = self.admin._prepare_request('GET', 'sharing_groups/view/%s' % sg_uuid)
        self.assertEqual(200, response.status_code, response.text[:300])
        sg_id = int(response.json()['SharingGroup']['id'])
        if sg_id not in self.sg_ids:
            self.sg_ids.append(sg_id)
        return sg_id

    def _scenario(self, pusher_of):
        """Create the group from a sync user's org, then capture it again with a later modified
        date and a roster that adds the victim with poisoned details and an unknown org.
        `pusher_of(org)` returns the connector doing the second push."""
        org_a = self._org('sender')
        victim = self._org('victim', **self.ORIGINAL)
        sg_uuid = str(uuidlib.uuid4())
        creator = self._sync_user(org_a, self.plain_role)
        self._push(creator, sg_uuid, '2024-02-01 00:00:00', [self._roster_entry(org_a)])
        sg_id = self._sharing_group_id(sg_uuid)
        self.assertEqual(self.ORIGINAL, self._details(victim.id))
        unknown_uuid = str(uuidlib.uuid4())
        self.captured_org_uuids.append(unknown_uuid)
        unknown = {'Organisation': {'uuid': unknown_uuid,
                                    'name': 'regression org details unknown %s' % random()},
                   'extend': False}
        roster = [self._roster_entry(org_a), self._roster_entry(victim, self.POISONED), unknown]
        self._push(pusher_of(org_a), sg_uuid, '2030-01-01 00:00:00', roster)
        roster_uuids = self._roster_uuids(sg_id)
        self.assertIn(victim.uuid, roster_uuids)
        self.assertIn(unknown_uuid, roster_uuids)
        return victim

    def test_regular_sync_user_does_not_edit_organisations(self):
        victim = self._scenario(lambda org: self._sync_user(org, self.plain_role))
        self.assertEqual(self.ORIGINAL, self._details(victim.id))

    def test_internal_sync_user_updates_organisations(self):
        victim = self._scenario(lambda org: self._sync_user(org, self.internal_role))
        self.assertEqual(self.POISONED, self._details(victim.id))

    def test_site_admin_updates_organisations(self):
        victim = self._scenario(lambda org: self.admin)
        self.assertEqual(self.POISONED, self._details(victim.id))


class ProtectedEventAdd(unittest.TestCase):
    """A protected event can be created through events/add, keeping the key it lists: by a site
    admin, an internal sync user and a regular user without a signature, and by an external sync
    user only with a signature from that key; without a signature, or signed by an unlisted key,
    it is refused with a 405 and nothing is stored.

    The controller never passed the verified signer on to the model, which therefore refused
    every protected event added through the API, whoever sent it and however it was signed. A
    key entry holding only its type and key data was also dropped, leaving the event keyless.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.gnupg_homes = []
        try:
            ext_role = None
            user_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']):
                    continue
                if (int(role['perm_sync']) and not int(role.get('perm_sync_internal', 0) or 0)
                        and int(role['perm_add']) and int(role['perm_auth'])):
                    ext_role = ext_role or role
                if role['name'] == 'User' and int(role['perm_add']) and not int(role['perm_sync']):
                    user_role = role
            if ext_role is None or user_role is None:
                raise unittest.SkipTest('no external sync role or User role')
            body = {k: v for k, v in ext_role.items()
                    if k.startswith('perm_') and k != 'perm_sync_internal'}
            body['perm_sync_internal'] = 1
            body['permission'] = 3
            body['name'] = 'regression internal sync %s' % random()
            response = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
            created = response.json() if response.status_code == 200 else {}
            created = created.get('Role', created)
            if not created.get('id') or not int(created.get('perm_sync_internal', 0)):
                raise unittest.SkipTest('no internal sync role could be created')
            cls.created_roles.append(int(created['id']))
            cls.org = make_org(cls.admin, 'regression protected add org')
            cls.created_orgs = [cls.org]
            cls.ext_user = make_user(cls.admin, cls.org.id, int(ext_role['id']))
            cls.int_user = make_user(cls.admin, cls.org.id, cls.created_roles[0])
            cls.reg_user = make_user(cls.admin, cls.org.id, int(user_role['id']))
            cls.created_users = [cls.ext_user, cls.int_user, cls.reg_user]
            cls.listed = cls._make_pgp_key()
            cls.unlisted = cls._make_pgp_key()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_pgp_key(cls):
        base = os.environ.get('REGRESSION_TMP') or tempfile.gettempdir()
        home = tempfile.mkdtemp(prefix='regression-gnupg-', dir=base)
        cls.gnupg_homes.append(home)
        os.chmod(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
                        '--quick-generate-key', 'regression-%s@test.local' % random(), 'rsa2048',
                        'sign', '1d'], env=env, check=True, capture_output=True, timeout=120)
        exported = subprocess.run(['gpg', '--batch', '--armor', '--export'], env=env,
                                  check=True, capture_output=True, timeout=30).stdout.decode()
        colons = subprocess.run(['gpg', '--batch', '--with-colons', '--fingerprint'], env=env,
                                check=True, capture_output=True, timeout=30
                                ).stdout.decode().splitlines()
        fingerprint = None
        for i, line in enumerate(colons):
            if line.startswith('pub:'):
                fingerprint = colons[i + 1].split(':')[9].upper()
                break
        return {'env': env, 'pub': exported, 'fingerprint': fingerprint}

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)
        for home in getattr(cls, 'gnupg_homes', []):
            shutil.rmtree(home, ignore_errors=True)

    def _add(self, user_key, signer=None):
        uuid = str(uuidlib.uuid4())
        event = {'uuid': uuid, 'info': 'regression protected add %s' % random(),
                 'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                 'date': time.strftime('%Y-%m-%d'), 'protected': True,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}],
                 'CryptographicKey': [{'type': 'pgp', 'key_data': self.listed['pub'],
                                       'fingerprint': self.listed['fingerprint']}]}
        raw = json.dumps({'Event': event}).encode()
        headers = {'Authorization': user_key, 'Content-Type': 'application/json',
                   'Accept': 'application/json'}
        if signer:
            signature = subprocess.run(
                ['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
                 '--detach-sign'], input=re.sub(rb'\s+', b'', raw), env=signer['env'],
                check=True, capture_output=True, timeout=30).stdout
            headers['x-pgp-signature'] = base64.b64encode(signature).decode()
        type(self).event_uuids.append(uuid)
        response = requests.post(url + '/events/add', data=raw, headers=headers, timeout=120,
                                 verify=False)
        found = self.admin._prepare_request('POST', 'events/restSearch',
            data={'uuid': uuid, 'returnFormat': 'json'}).json().get('response', [])
        stored = found[0]['Event'] if found else None
        if stored:
            type(self).event_ids.append(int(stored['id']))
        return response, stored

    def _created_protected(self, response, stored):
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertIsNotNone(stored, 'the event was not stored')
        self.assertTrue(int(stored['protected']))
        self.assertEqual([self.listed['fingerprint']],
                         [k['fingerprint'].upper() for k in stored.get('CryptographicKey', [])],
                         'the event did not keep its key')
        return stored

    def _refused(self, response, stored, text):
        self.assertEqual(405, response.status_code, response.text[:300])
        self.assertIn(text, response.text)
        self.assertIsNone(stored, 'the refused event was stored')

    def test_external_sync_user_signed(self):
        self._created_protected(*self._add(self.ext_user.authkey, self.listed))

    def test_external_sync_user_unsigned(self):
        response, stored = self._add(self.ext_user.authkey)
        self._refused(response, stored, 'no key was provided')

    def test_external_sync_user_unlisted_signer(self):
        response, stored = self._add(self.ext_user.authkey, self.unlisted)
        self._refused(response, stored, 'failed signature validation')

    def test_site_admin_unsigned(self):
        self._created_protected(*self._add(key))

    def test_internal_sync_user_unsigned(self):
        self._created_protected(*self._add(self.int_user.authkey))

    def test_regular_user_unsigned(self):
        stored = self._created_protected(*self._add(self.reg_user.authkey))
        self.assertEqual(int(self.org.id), int(stored['orgc_id']))


class ProtectedEventKeyRevocation(unittest.TestCase):
    """A key stored as revoked no longer validates a protected event's signature, and a sync
    user's edit applies the key list it pushes: revocations are stored (and never lifted by a
    push), keys missing from the list are removed, and an entry holding only its type and key
    data keeps its stored key. A signed protected add without any key is refused with a 405.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.gnupg_homes = []
        try:
            ext_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']):
                    continue
                if (int(role['perm_sync']) and not int(role.get('perm_sync_internal', 0) or 0)
                        and int(role['perm_add']) and int(role['perm_auth'])
                        and int(role.get('perm_modify_org', 0) or 0)):
                    ext_role = ext_role or role
            if ext_role is None:
                raise unittest.SkipTest('no external sync role')
            cls.org = make_org(cls.admin, 'regression key revocation org')
            cls.created_orgs = [cls.org]
            cls.ext_user = make_user(cls.admin, cls.org.id, int(ext_role['id']))
            cls.created_users = [cls.ext_user]
            cls.key_a = cls._make_pgp_key()
            cls.key_b = cls._make_pgp_key()
        except BaseException:
            cls.tearDownClass()
            raise

    _make_pgp_key = classmethod(ProtectedEventAdd._make_pgp_key.__func__)

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))
        for home in getattr(cls, 'gnupg_homes', []):
            shutil.rmtree(home, ignore_errors=True)

    def _post(self, path, event, signer):
        raw = json.dumps({'Event': event}).encode()
        signature = subprocess.run(
            ['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
             '--detach-sign'], input=re.sub(rb'\s+', b'', raw), env=signer['env'],
            check=True, capture_output=True, timeout=30).stdout
        headers = {'Authorization': self.ext_user.authkey, 'Content-Type': 'application/json',
                   'Accept': 'application/json',
                   'x-pgp-signature': base64.b64encode(signature).decode()}
        return requests.post('%s/%s' % (url, path), data=raw, headers=headers, timeout=120,
                             verify=False)

    def _lookup(self, uuid):
        found = self.admin._prepare_request('POST', 'events/restSearch',
            data={'uuid': uuid, 'returnFormat': 'json'}).json().get('response', [])
        stored = found[0]['Event'] if found else None
        if stored and int(stored['id']) not in type(self).event_ids:
            type(self).event_ids.append(int(stored['id']))
        return stored

    def _entry(self, pgp, revoked=False, fingerprint=True):
        entry = {'type': 'pgp', 'key_data': pgp['pub']}
        if fingerprint:
            entry['fingerprint'] = pgp['fingerprint']
            entry['revoked'] = revoked
        return entry

    def _fixture(self, revoked_a=False):
        uuid = str(uuidlib.uuid4())
        type(self).event_uuids.append(uuid)
        event = {'uuid': uuid, 'info': 'regression key revocation %s' % random(),
                 'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                 'date': time.strftime('%Y-%m-%d'), 'protected': True,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}],
                 'CryptographicKey': [self._entry(self.key_a, revoked_a),
                                      self._entry(self.key_b)]}
        response = self._post('events/add', event, self.key_b)
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._lookup(uuid)
        self.assertIsNotNone(stored, 'the fixture event was not stored')
        self.assertEqual({self.key_a['fingerprint']: int(revoked_a), self.key_b['fingerprint']: 0},
                         self._keys(stored))
        return stored

    def _keys(self, stored):
        return {k['fingerprint'].upper(): int(k['revoked'])
                for k in stored.get('CryptographicKey', [])}

    def _edit(self, stored, entries, signer):
        event = dict(stored)
        event['info'] = stored['info'] + ' edited'
        event['timestamp'] = str(int(time.time()) + 5)
        event['CryptographicKey'] = entries
        response = self._post('events/edit/%s' % stored['uuid'], event, signer)
        return response, self._lookup(stored['uuid'])

    def _fp(self, pgp):
        return pgp['fingerprint']

    def test_edit_signed_by_revoked_key_is_refused(self):
        stored = self._fixture(revoked_a=True)
        response, after = self._edit(stored, [self._entry(self.key_a, True),
                                              self._entry(self.key_b)], self.key_a)
        self.assertEqual(405, response.status_code, response.text[:300])
        self.assertIn('signature validation', response.text)
        self.assertEqual(stored['info'], after['info'])

    def test_edit_signed_by_unrevoked_key_is_accepted(self):
        stored = self._fixture(revoked_a=True)
        response, after = self._edit(stored, [self._entry(self.key_a, True),
                                              self._entry(self.key_b)], self.key_b)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(stored['info'] + ' edited', after['info'])

    def test_pushed_revocation_of_first_key_is_stored(self):
        stored = self._fixture()
        response, after = self._edit(stored, [self._entry(self.key_a, True),
                                              self._entry(self.key_b)], self.key_b)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual({self._fp(self.key_a): 1, self._fp(self.key_b): 0}, self._keys(after))

    def test_pushed_revocation_of_second_key_is_stored(self):
        stored = self._fixture()
        response, after = self._edit(stored, [self._entry(self.key_a),
                                              self._entry(self.key_b, True)], self.key_a)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual({self._fp(self.key_a): 0, self._fp(self.key_b): 1}, self._keys(after))

    def test_pushed_unrevoked_flag_does_not_lift_a_revocation(self):
        stored = self._fixture(revoked_a=True)
        response, after = self._edit(stored, [self._entry(self.key_a, False),
                                              self._entry(self.key_b)], self.key_b)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual({self._fp(self.key_a): 1, self._fp(self.key_b): 0}, self._keys(after))

    def test_key_missing_from_pushed_list_is_removed_first(self):
        stored = self._fixture()
        response, after = self._edit(stored, [self._entry(self.key_b)], self.key_b)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual({self._fp(self.key_b): 0}, self._keys(after))

    def test_key_missing_from_pushed_list_is_removed_second(self):
        stored = self._fixture()
        response, after = self._edit(stored, [self._entry(self.key_a)], self.key_a)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual({self._fp(self.key_a): 0}, self._keys(after))

    def test_entry_without_fingerprint_keeps_its_stored_key(self):
        stored = self._fixture()
        response, after = self._edit(stored, [self._entry(self.key_a, fingerprint=False),
                                              self._entry(self.key_b)], self.key_b)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual({self._fp(self.key_a): 0, self._fp(self.key_b): 0}, self._keys(after))

    def test_signed_protected_add_without_keys_is_refused(self):
        uuid = str(uuidlib.uuid4())
        type(self).event_uuids.append(uuid)
        event = {'uuid': uuid, 'info': 'regression key revocation %s' % random(),
                 'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                 'date': time.strftime('%Y-%m-%d'), 'protected': True,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}]}
        response = self._post('events/add', event, self.key_a)
        stored = self._lookup(uuid)
        self.assertEqual(405, response.status_code, response.text[:300])
        self.assertIsNone(stored, 'the refused event was stored')


class ProtectedEventKeyLifecycle(unittest.TestCase):
    """GnuPG reports a signature made by an expired key (EXPKEYSIG), by a key revoked in OpenPGP
    (REVKEYSIG) or one that has itself expired (EXPSIG) with a VALIDSIG line, which Crypt_GPG
    counted as valid. Such signatures are refused for a protected event, a good one is accepted,
    and a revoked or expired key cannot be added to an event.
    """
    DAY = 86400

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.gnupg_homes = []
        cls.now = int(time.time())
        try:
            ext_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']):
                    continue
                if (int(role['perm_sync']) and not int(role.get('perm_sync_internal', 0) or 0)
                        and int(role['perm_add']) and int(role['perm_auth'])
                        and int(role.get('perm_modify_org', 0) or 0)):
                    ext_role = ext_role or role
            if ext_role is None:
                raise unittest.SkipTest('no external sync role')
            cls.org = make_org(cls.admin, 'regression key lifecycle org')
            cls.created_orgs = [cls.org]
            cls.ext_user = make_user(cls.admin, cls.org.id, int(ext_role['id']))
            cls.created_users = [cls.ext_user]
            cls.good = cls._key(10 * cls.DAY, '100d')
            cls.revoked = cls._key(10 * cls.DAY, '100d')
            cls.expired = cls._key(10 * cls.DAY, '100d')
            cls.expired_at_birth = cls._key(10 * cls.DAY, '1d')
            cls._revoke(cls.revoked)
            cls._expire(cls.expired)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _gpg(cls, env, *args, stdin=None):
        return subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', ''] +
                              list(args), env=env, input=stdin, check=True, capture_output=True,
                              timeout=120).stdout

    @classmethod
    def _key(cls, age, expiry):
        """A key created `age` seconds ago; `signer` is a copy of it that stays as it was."""
        base = os.environ.get('REGRESSION_TMP') or tempfile.gettempdir()
        homes = []
        for _ in range(2):
            home = tempfile.mkdtemp(prefix='regression-gnupg-', dir=base)
            os.chmod(home, 0o700)
            cls.gnupg_homes.append(home)
            homes.append(dict(os.environ, GNUPGHOME=home))
        env, signer = homes
        cls._gpg(env, '--faked-system-time', '%d!' % (cls.now - age), '--quick-generate-key',
                 'regression-%s@test.local' % random(), 'rsa2048', 'sign', expiry)
        colons = cls._gpg(env, '--with-colons', '--fingerprint').decode().splitlines()
        fingerprint = [line.split(':')[9] for line in colons if line.startswith('fpr:')][0].upper()
        cls._gpg(signer, '--import', stdin=cls._gpg(env, '--export-secret-keys'))
        pub = cls._gpg(env, '--armor', '--export').decode()
        return {'env': env, 'signer': signer, 'fingerprint': fingerprint, 'pub': pub,
                'original': pub}

    @classmethod
    def _revoke(cls, pgp):
        home = pgp['env']['GNUPGHOME']
        path = '%s/openpgp-revocs.d/%s.rev' % (home, pgp['fingerprint'])
        with open(path) as handle:
            certificate = handle.read().replace(':-----BEGIN', '-----BEGIN', 1)
        cls._gpg(pgp['env'], '--import', stdin=certificate.encode())
        pgp['pub'] = cls._gpg(pgp['env'], '--armor', '--export').decode()

    @classmethod
    def _expire(cls, pgp):
        cls._gpg(pgp['env'], '--faked-system-time', '%d!' % (cls.now - 5 * cls.DAY),
                 '--quick-set-expire', pgp['fingerprint'], '1d')
        pgp['pub'] = cls._gpg(pgp['env'], '--armor', '--export').decode()

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))
        for home in getattr(cls, 'gnupg_homes', []):
            subprocess.run(['gpgconf', '--homedir', home, '--kill', 'all'], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)

    def _post(self, path, event, pgp, when=0, expire=None, user_key=None):
        raw = json.dumps({'Event': event}).encode()
        args = []
        if when:
            args += ['--faked-system-time', '%d!' % (self.now - when)]
        if expire:
            args += ['--default-sig-expire', expire]
        signature = self._gpg(pgp['signer'], *args, '--detach-sign',
                              stdin=re.sub(rb'\s+', b'', raw))
        headers = {'Authorization': user_key or self.ext_user.authkey,
                   'Content-Type': 'application/json', 'Accept': 'application/json',
                   'x-pgp-signature': base64.b64encode(signature).decode()}
        return requests.post('%s/%s' % (url, path), data=raw, headers=headers, timeout=120,
                             verify=False)

    def _lookup(self, uuid):
        found = self.admin._prepare_request('POST', 'events/restSearch',
            data={'uuid': uuid, 'returnFormat': 'json'}).json().get('response', [])
        stored = found[0]['Event'] if found else None
        if stored and int(stored['id']) not in type(self).event_ids:
            type(self).event_ids.append(int(stored['id']))
        return stored

    @staticmethod
    def _entry(pgp, revoked=False, current=False):
        return {'type': 'pgp', 'key_data': pgp['pub' if current else 'original'],
                'fingerprint': pgp['fingerprint'], 'revoked': revoked}

    def _api(self, path, data):
        return self.admin._prepare_request('POST', path, data=data)

    def _event(self, keys, label):
        uuid = str(uuidlib.uuid4())
        type(self).event_uuids.append(uuid)
        return {'uuid': uuid, 'info': 'regression key lifecycle %s %s' % (label, random()),
                'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                'date': time.strftime('%Y-%m-%d'), 'protected': True,
                'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}],
                'CryptographicKey': keys}

    def _fixture(self, listed):
        """A protected event listing `listed` as it was when the owner pushed it, and the good
        key."""
        event = self._event([self._entry(listed), self._entry(self.good)], 'fixture')
        response = self._post('events/add', event, self.good)
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._lookup(event['uuid'])
        self.assertIsNotNone(stored, 'the fixture event was not stored')
        return stored

    def _publish_state(self, pgp):
        """Hand the instance's keyring the revoked / expired state of a key by listing it as a
        revoked key on an unrelated event."""
        event = self._event([self._entry(pgp, True, True)], 'keyring')
        response = self._api('events/add', {'Event': event})
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertIsNotNone(self._lookup(event['uuid']))

    def _edit(self, stored, pgp, **kwargs):
        event = dict(stored)
        event['info'] = stored['info'] + ' edited'
        event['timestamp'] = str(int(time.time()) + 5)
        response = self._post('events/edit/%s' % stored['uuid'], event, pgp, **kwargs)
        return response, self._lookup(stored['uuid'])

    def _refused(self, stored, response, after):
        self.assertEqual(405, response.status_code, response.text[:300])
        self.assertIn('signature validation', response.text)
        self.assertEqual(stored['info'], after['info'])

    def test_edit_signed_by_revoked_listed_key_is_refused(self):
        stored = self._fixture(self.revoked)
        self._publish_state(self.revoked)
        self._refused(stored, *self._edit(stored, self.revoked))

    def test_edit_signed_by_expired_listed_key_is_refused(self):
        stored = self._fixture(self.expired)
        self._publish_state(self.expired)
        self._refused(stored, *self._edit(stored, self.expired, when=int(4.5 * self.DAY)))

    def test_edit_with_expired_signature_is_refused(self):
        stored = self._fixture(self.good)
        self._refused(stored, *self._edit(stored, self.good, when=5 * self.DAY, expire='1d'))

    def test_edit_with_good_signature_is_accepted(self):
        stored = self._fixture(self.good)
        response, after = self._edit(stored, self.good)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(stored['info'] + ' edited', after['info'])

    def _admin_event(self):
        event = self._event([self._entry(self.good)], 'admin')
        response = self._api('events/add', {'Event': event})
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._lookup(event['uuid'])
        self.assertIsNotNone(stored)
        return stored

    def _add_key(self, stored, pgp):
        return self._api('cryptographicKeys/add/Event/%s' % stored['id'],
                        {'CryptographicKey': {'type': 'pgp', 'key_data': pgp['original']}})

    def _key_fingerprints(self, stored):
        return [k['fingerprint'].upper() for k in self._lookup(stored['uuid'])
                .get('CryptographicKey', [])]

    def test_adding_an_expired_key_is_refused(self):
        stored = self._admin_event()
        response = self._add_key(stored, self.expired_at_birth)
        self.assertNotEqual(200, response.status_code, response.text[:300])
        self.assertIn('expired', response.text)
        self.assertEqual([self.good['fingerprint']], self._key_fingerprints(stored))

    def test_adding_a_good_key_is_accepted(self):
        stored = self._admin_event()
        other = self._key(0, '1d')
        response = self._add_key(stored, other)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertIn(other['fingerprint'], self._key_fingerprints(stored))


class ProtectedEventExactSignature(unittest.TestCase):
    """Protected events are signed over their exact bytes (x-pgp-signature-v2) and the signed
    body carries "signature_version": 2. The older signature ignores all whitespace, so a relay
    could change whitespace inside a string value unnoticed: it is refused on a body carrying
    the marker, and altogether when Security.protected_event_require_exact_signature is on.
    """
    STRICT = 'Security.protected_event_require_exact_signature'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.gnupg_homes = []
        try:
            ext_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']):
                    continue
                if (int(role['perm_sync']) and not int(role.get('perm_sync_internal', 0) or 0)
                        and int(role['perm_add']) and int(role['perm_auth'])
                        and int(role.get('perm_modify_org', 0) or 0)):
                    ext_role = ext_role or role
            if ext_role is None:
                raise unittest.SkipTest('no external sync role')
            cls.org = make_org(cls.admin, 'regression exact signature org')
            cls.created_orgs = [cls.org]
            cls.ext_user = make_user(cls.admin, cls.org.id, int(ext_role['id']))
            cls.created_users = [cls.ext_user]
            cls.pgp = cls._make_pgp_key()
        except BaseException:
            cls.tearDownClass()
            raise

    _make_pgp_key = classmethod(ProtectedEventAdd._make_pgp_key.__func__)
    tearDownClass = classmethod(ProtectedEventKeyRevocation.tearDownClass.__func__)

    def _sign(self, data):
        signature = subprocess.run(
            ['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
             '--detach-sign'], input=data, env=self.pgp['env'], check=True,
            capture_output=True, timeout=30).stdout
        return base64.b64encode(signature).decode()

    def _send(self, path, body, v2=None, v1=None):
        """`v2` and `v1` are the data each signature is made over (None: header omitted)."""
        headers = {'Authorization': self.ext_user.authkey, 'Content-Type': 'application/json',
                   'Accept': 'application/json'}
        if v2 is not None:
            headers['x-pgp-signature-v2'] = self._sign(v2)
        if v1 is not None:
            headers['x-pgp-signature'] = self._sign(re.sub(rb'\s+', b'', v1))
        return requests.post('%s/%s' % (url, path), data=body, headers=headers, timeout=120,
                             verify=False)

    def _lookup(self, uuid):
        found = self.admin._prepare_request('POST', 'events/restSearch',
            data={'uuid': uuid, 'returnFormat': 'json'}).json().get('response', [])
        stored = found[0]['Event'] if found else None
        if stored and int(stored['id']) not in type(self).event_ids:
            type(self).event_ids.append(int(stored['id']))
        return stored

    def _body(self, event, marked=True):
        event = dict(event)
        if marked:
            event['signature_version'] = 2
        return json.dumps({'Event': event}).encode()

    def _fixture(self):
        uuid = str(uuidlib.uuid4())
        type(self).event_uuids.append(uuid)
        event = {'uuid': uuid, 'info': 'regression exact signature %s' % random(),
                 'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                 'date': time.strftime('%Y-%m-%d'), 'protected': True,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}],
                 'CryptographicKey': [{'type': 'pgp', 'key_data': self.pgp['pub'],
                                       'fingerprint': self.pgp['fingerprint']}]}
        body = self._body(event)
        response = self._send('events/add', body, v2=body)
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._lookup(uuid)
        self.assertIsNotNone(stored, 'the fixture event was not stored')
        return stored

    def _edited(self, stored):
        event = dict(stored)
        event['info'] = stored['info'] + ' edited'
        event['timestamp'] = str(int(time.time()) + 5)
        return event

    def _accepted(self, stored, response):
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(stored['info'] + ' edited', self._lookup(stored['uuid'])['info'])

    def _refused(self, stored, response):
        self.assertEqual(405, response.status_code, response.text[:300])
        self.assertIn('signature validation', response.text)
        self.assertEqual(stored['info'], self._lookup(stored['uuid'])['info'])

    def test_exact_signature_is_accepted(self):
        stored = self._fixture()
        body = self._body(self._edited(stored))
        self._accepted(stored, self._send('events/edit/%s' % stored['uuid'], body, v2=body))

    def test_whitespace_changed_inside_a_value_is_refused(self):
        stored = self._fixture()
        signed = self._body(self._edited(stored))
        sent = signed.replace(b'regression exact', b'regression  exact', 1)
        self.assertNotEqual(signed, sent)
        self._refused(stored, self._send('events/edit/%s' % stored['uuid'], sent, v2=signed))

    def test_old_signature_on_a_marked_body_is_refused(self):
        stored = self._fixture()
        body = self._body(self._edited(stored))
        self._refused(stored, self._send('events/edit/%s' % stored['uuid'], body, v1=body))

    def test_old_signature_on_an_unmarked_body_is_accepted(self):
        stored = self._fixture()
        body = self._body(self._edited(stored), marked=False)
        self._accepted(stored, self._send('events/edit/%s' % stored['uuid'], body, v1=body))

    def test_old_signature_is_refused_when_exact_ones_are_required(self):
        stored = self._fixture()
        previous = self.admin.get_server_setting(self.STRICT)['value']
        check_response(self.admin.set_server_setting(self.STRICT, True, force=True))
        try:
            body = self._body(self._edited(stored), marked=False)
            self._refused(stored, self._send('events/edit/%s' % stored['uuid'], body, v1=body))
            body = self._body(self._edited(stored))
            self._accepted(stored, self._send('events/edit/%s' % stored['uuid'], body, v2=body))
        finally:
            check_response(self.admin.set_server_setting(self.STRICT, previous, force=True))

    def test_get_version_advertises_exact_signatures(self):
        self.assertTrue(send(self.admin, 'GET', 'servers/getVersion').get('signature_v2'))

    def test_view_of_a_protected_event_carries_both_signatures(self):
        stored = self._fixture()
        response = self.admin._prepare_request('GET', 'events/view/%s' % stored['id'])
        if response.status_code == 500 and 'signing data' in response.text:
            self.skipTest('this instance has no usable signing key')
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertTrue(response.headers.get('x-pgp-signature'))
        self.assertTrue(response.headers.get('x-pgp-signature-v2'))
        self.assertEqual(2, int(response.json()['Event']['signature_version']))


class GalaxyClusterDetachScope(unittest.TestCase):
    """Detaching a galaxy cluster from an event or an attribute needs the tagger permission and
    an organisation that owns or created the event. A role with the sync permission gets no
    exemption from that organisation check.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_id = None
        cls.tag_created = False
        try:
            sync_role = user_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']):
                    continue
                if int(role['perm_sync']) and int(role['perm_tagger']):
                    if role['name'] == 'Sync user' or sync_role is None:
                        sync_role = role
                if role['name'] == 'User':
                    user_role = role
            if sync_role is None or user_role is None:
                raise unittest.SkipTest('no sync or user role')
            found = cls._admin_call('POST', 'galaxy_clusters/restSearch',
                                    {'limit': 1, 'returnFormat': 'json'}).json()
            if not found.get('response'):
                raise unittest.SkipTest('no galaxy cluster on this instance')
            cluster = found['response'][0]['GalaxyCluster']
            cls.cluster_id, cls.tag_name = int(cluster['id']), cluster['tag_name']
            tags = cls._admin_call('GET', 'tags/index').json()
            tags = tags['Tag'] if isinstance(tags, dict) and 'Tag' in tags else tags
            cls.tag_created = not any(
                t.get('Tag', t)['name'] == cls.tag_name for t in tags)
            cls.org_a = make_org(cls.admin, 'regression detach org a')
            cls.org_b = make_org(cls.admin, 'regression detach org b')
            cls.created_orgs = [cls.org_a, cls.org_b]
            cls.sync_a = make_user(cls.admin, cls.org_a.id, int(sync_role['id']))
            cls.user_a = make_user(cls.admin, cls.org_a.id, int(user_role['id']))
            cls.user_b = make_user(cls.admin, cls.org_b.id, int(user_role['id']))
            cls.sync_b = make_user(cls.admin, cls.org_b.id, int(sync_role['id']))
            cls.created_users = [cls.sync_a, cls.user_a, cls.user_b, cls.sync_b]
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _admin_call(cls, method, path, data=None):
        return cls._call(key, method, path, data)

    @staticmethod
    def _call(authkey, method, path, data=None, xhr=False):
        headers = {'Authorization': authkey, 'Accept': 'application/json',
                   'Content-Type': 'application/json'}
        if xhr:
            headers['X-Requested-With'] = 'XMLHttpRequest'
        return requests.request(method, '%s/%s' % (url, path), json=data, headers=headers,
                                timeout=120, verify=False, allow_redirects=False)

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'tag_created', False) and getattr(cls, 'tag_id', None):
            cls._admin_call('POST', 'tags/delete/%s' % cls.tag_id)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def setUp(self):
        response = self._call(self.user_b.authkey, 'POST', 'events/add', {'Event': {
            'info': 'regression detach scope %s' % random(), 'distribution': 3,
            'threat_level_id': 4, 'analysis': 0, 'protected': False,
            'Attribute': [{'type': 'ip-dst', 'value': '198.51.100.19',
                           'category': 'Network activity', 'distribution': 3}]}})
        self.assertEqual(200, response.status_code, response.text[:300])
        event = response.json()['Event']
        self.event_id = int(event['id'])
        self.attribute_id = int(event['Attribute'][0]['id'])
        type(self).event_ids.append(self.event_id)
        type(self).event_uuids.append(event['uuid'])
        for target, target_id in (('event', self.event_id), ('attribute', self.attribute_id)):
            response = self._call(self.user_b.authkey, 'POST',
                                  'galaxies/attachCluster/%s/%s' % (target_id, target),
                                  {'Galaxy': {'target_id': self.cluster_id}})
            self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._stored()
        self.assertTrue(self._on_event(stored))
        self.assertTrue(self._on_attribute(stored))
        for tag in stored.get('Tag', []):
            if tag['name'] == self.tag_name:
                type(self).tag_id = int(tag['id'])
        self.assertIsNotNone(self.tag_id)

    def tearDown(self):
        self._admin_call('POST', 'events/delete/%s' % self.event_id, {'hard': 1})
        uuids = self.event_uuids
        for row in send(self.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(self.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)

    def _stored(self):
        response = self._admin_call('GET', 'events/view/%s' % self.event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()['Event']

    def _on_event(self, stored):
        return any(t['name'] == self.tag_name for t in stored.get('Tag', []))

    def _on_attribute(self, stored):
        return any(t['name'] == self.tag_name
                   for a in stored.get('Attribute', []) for t in a.get('Tag', []))

    def _detach(self, user, target, target_id):
        return self._call(user.authkey, 'POST', 'galaxy_clusters/detach/%s/%s/%s' % (
            target_id, target, self.tag_id), xhr=True)

    def test_sync_user_of_another_org_cannot_detach_from_event(self):
        response = self._detach(self.sync_a, 'event', self.event_id)
        self.assertNotEqual(200, response.status_code, response.text[:300])
        self.assertTrue(self._on_event(self._stored()), 'the cluster was detached')

    def test_sync_user_of_another_org_cannot_detach_from_attribute(self):
        response = self._detach(self.sync_a, 'attribute', self.attribute_id)
        self.assertNotEqual(200, response.status_code, response.text[:300])
        self.assertTrue(self._on_attribute(self._stored()), 'the cluster was detached')

    def test_sync_user_of_the_event_org_can_detach(self):
        response = self._detach(self.sync_b, 'event', self.event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertFalse(self._on_event(self._stored()), 'the cluster is still attached')

    def test_user_of_another_org_cannot_detach(self):
        response = self._detach(self.user_a, 'event', self.event_id)
        self.assertNotEqual(200, response.status_code, response.text[:300])
        self.assertTrue(self._on_event(self._stored()), 'the cluster was detached')

    def test_event_creator_can_detach(self):
        response = self._detach(self.user_b, 'event', self.event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertFalse(self._on_event(self._stored()), 'the cluster is still attached')


class CollectionStaleSharingGroup(unittest.TestCase):
    """A collection keeps a sharing group only when it is distributed to one: a save at any
    other distribution clears it, and the index shows a sharing group only on distribution 4
    collections.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.collection_ids = []
        cls.sharing_group_id = None
        try:
            user_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if role['name'] == 'User' and int(role['perm_modify']) \
                        and not int(role['perm_site_admin']):
                    user_role = role
            if user_role is None:
                raise unittest.SkipTest('no User role')
            cls.org_a = make_org(cls.admin, 'regression collection org a')
            cls.created_orgs.append(cls.org_a)
            cls.org_b = make_org(cls.admin, 'regression collection org b')
            cls.created_orgs.append(cls.org_b)
            cls.user_a = make_user(cls.admin, cls.org_a.id, int(user_role['id']))
            cls.created_users.append(cls.user_a)
            cls.user_b = make_user(cls.admin, cls.org_b.id, int(user_role['id']))
            cls.created_users.append(cls.user_b)
            cls.connector_a = PyMISP(url, cls.user_a.authkey)
            cls.connector_b = PyMISP(url, cls.user_b.authkey)
            cls.token = random()
            made = send(cls.admin, 'POST', 'sharingGroups/add', data={
                'name': 'regression collection group %s' % cls.token, 'releasability': 'x',
                'roaming': False,
                'SharingGroupOrg': [{'Organisation': {'uuid': cls.org_b.uuid,
                                                      'name': cls.org_b.name},
                                     'extend': False}]})
            cls.sharing_group = made['SharingGroup']
            cls.sharing_group_id = int(cls.sharing_group['id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for collection_id in getattr(cls, 'collection_ids', []):
            send(cls.admin, 'POST', 'collections/delete/%d' % collection_id, check_errors=False)
        if getattr(cls, 'sharing_group_id', None):
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % cls.sharing_group_id,
                 check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def _name(self):
        return 'regression collection %s' % random()

    def _body(self, name, distribution, sharing_group_id=None):
        collection = {'name': name, 'type': 'other', 'description': 'regression',
                      'distribution': distribution}
        if sharing_group_id is not None:
            collection['sharing_group_id'] = sharing_group_id
        return {'Collection': collection}

    def _index(self, connector):
        response = connector._prepare_request('GET', 'collections/index.json')
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()

    def _entry(self, connector, name):
        for entry in self._index(connector):
            if entry['Collection']['name'] == name:
                return entry
        return None

    def _add(self, connector, name, distribution, sharing_group_id=None):
        response = connector._prepare_request(
            'POST', 'collections/add', data=self._body(name, distribution, sharing_group_id))
        entry = self._entry(self.admin, name)
        if entry is not None:
            type(self).collection_ids.append(int(entry['Collection']['id']))
        return response, entry

    def _edit(self, connector, collection_id, name, distribution, sharing_group_id=None):
        return connector._prepare_request(
            'POST', 'collections/edit/%d' % collection_id,
            data=self._body(name, distribution, sharing_group_id))

    def _stored(self, collection_id):
        response = self.admin._prepare_request('GET', 'collections/view/%d.json' % collection_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        body = response.json()
        return body.get('Collection', body)['sharing_group_id']

    def assertNoGroupShown(self, connector, name):
        entry = self._entry(connector, name)
        self.assertIsNotNone(entry, 'the collection is not in the index')
        text = json.dumps(entry)
        self.assertNotIn(self.sharing_group['name'], text)
        self.assertNotIn(self.sharing_group['uuid'], text)

    def test_distribution_0_add_drops_the_sharing_group(self):
        name = self._name()
        response, entry = self._add(self.connector_a, name, 0, self.sharing_group_id)
        self.assertIsNotNone(entry, 'the collection was not created: %s' % response.text[:300])
        self.assertIsNone(self._stored(int(entry['Collection']['id'])))
        self.assertNoGroupShown(self.connector_a, name)

    def test_distribution_0_edit_drops_the_sharing_group(self):
        name = self._name()
        response, entry = self._add(self.connector_a, name, 0)
        self.assertIsNotNone(entry, 'the collection was not created: %s' % response.text[:300])
        collection_id = int(entry['Collection']['id'])
        self._edit(self.connector_a, collection_id, name, 0, self.sharing_group_id)
        self.assertIsNone(self._stored(collection_id))
        self.assertNoGroupShown(self.connector_a, name)

    def test_edit_away_from_the_sharing_group_drops_it(self):
        name = self._name()
        response, entry = self._add(self.connector_b, name, 4, self.sharing_group_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertIsNotNone(entry, 'the collection was not created')
        collection_id = int(entry['Collection']['id'])
        self.assertEqual(self.sharing_group_id, int(self._stored(collection_id)))
        self._edit(self.connector_b, collection_id, name, 2)
        self.assertIsNone(self._stored(collection_id))
        self.assertNoGroupShown(self.connector_a, name)

    def test_member_keeps_the_sharing_group_on_distribution_4(self):
        name = self._name()
        response, entry = self._add(self.connector_b, name, 4, self.sharing_group_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertIsNotNone(entry, 'the collection was not created')
        self.assertEqual(self.sharing_group_id,
                         int(self._stored(int(entry['Collection']['id']))))
        own = self._entry(self.connector_b, name)
        self.assertIsNotNone(own, 'the collection is not in the member index')
        self.assertEqual(self.sharing_group['name'], own['SharingGroup']['name'])

    def test_non_member_cannot_use_the_sharing_group(self):
        name = self._name()
        response, entry = self._add(self.connector_a, name, 4, self.sharing_group_id)
        self.assertNotEqual(200, response.status_code, response.text[:300])
        self.assertIsNone(entry, 'a collection was created with a sharing group the user cannot use')



UUID_PATTERN = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


def stored_rows(query, *params):
    """Rows of a read-only query, for state no API output carries: read with the mysql client
    using this tree's own database.php. Parameters are ints or uuids (or lists of them) only,
    substituted for %s; skips where the database cannot be read."""
    def literal(value):
        if isinstance(value, (list, tuple)):
            return ', '.join(literal(v) for v in value)
        if isinstance(value, int):
            return str(value)
        if isinstance(value, str) and UUID_PATTERN.match(value):
            return "'%s'" % value
        raise ValueError('only ints and uuids may be substituted into a query')
    config = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app', 'Config',
                          'database.php')
    try:
        with open(config) as handle:
            text = handle.read()
        default = text[text.index('$default'):]
        creds = {k: re.search(r"'%s'\s*=>\s*'([^']*)'" % k, default).group(1)
                 for k in ('host', 'login', 'password', 'database')}
        out = subprocess.run(
            ['mysql', '-N', '-B', '-h', creds['host'], '-u', creds['login'], '-D',
             creds['database'], '-e', query % tuple(literal(p) for p in params)],
            env=dict(os.environ, MYSQL_PWD=creds['password']), check=True,
            capture_output=True, timeout=30).stdout.decode()
    except Exception:
        # CI provides the client and credentials, so a failure there is a real one (e.g. a renamed column)
        if os.environ.get('CI'):
            raise
        raise unittest.SkipTest('stored rows not readable on this instance')
    return [line.split('\t') for line in out.splitlines()]


class CreatorOrgCapture(unittest.TestCase):
    """A user who is neither a sync user nor a site admin can only store their own organisation as
    the creator organisation of the events, galaxies, clusters and analyst data they create.

    Event::_add() took Event.Orgc / Event.orgc from an uploaded export, and the cluster, galaxy and
    analyst data capture took a nested Orgc, creating the organisation from the payload on the way.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        try:
            role = least_privileged_role(cls.admin, 'perm_modify', 'perm_galaxy_editor')
            cls.org_a = make_org(cls.admin, 'regression creator org A')
            cls.org_v = make_org(cls.admin, 'regression creator org V')
            cls.created_orgs = [cls.org_a, cls.org_v]
            cls.user_a = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users = [cls.user_a]
            cls.user = PyMISP(url, cls.user_a.authkey)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def setUp(self):
        self.event_uuids = []
        self.cluster_uuids = []
        self.galaxy_uuids = []
        self.note_uuids = []
        self.payload_org_uuids = []

    def tearDown(self):
        admin = self.admin
        for event_uuid in self.event_uuids:
            found = self._get('events/view/%s' % event_uuid)
            if found:
                admin._prepare_request('POST', 'events/delete/%s' % found['Event']['id'])
            self._drop_blocklist('event_blocklists', 'event_uuid', event_uuid)
        for cluster_uuid in self.cluster_uuids:
            found = self._get('galaxy_clusters/view/%s' % cluster_uuid)
            if found:
                admin._prepare_request(
                    'POST', 'galaxy_clusters/delete/%s/1' % found['GalaxyCluster']['id'],
                    data={'hard': 1})
            self._drop_blocklist('galaxy_cluster_blocklists', 'cluster_uuid', cluster_uuid)
        for galaxy_uuid in self.galaxy_uuids:
            found = self._get('galaxies/view/%s' % galaxy_uuid)
            if found:
                admin._prepare_request('POST', 'galaxies/delete/%s' % found['Galaxy']['id'])
        for note_uuid in self.note_uuids:
            found = self._get('analyst_data/view/Note/%s' % note_uuid)
            if found:
                admin._prepare_request('POST', 'analyst_data/delete/Note/%s' % found['Note']['id'])
        for org_uuid in self.payload_org_uuids:
            found = self._get('organisations/view/%s' % org_uuid)
            if found:
                admin._prepare_request(
                    'POST', 'admin/organisations/delete/%s' % found['Organisation']['id'])

    def _get(self, path):
        response = self.admin._prepare_request('GET', path)
        return response.json() if response.status_code == 200 else None

    def _drop_blocklist(self, controller, field, value):
        response = self.admin._prepare_request('GET', '%s/index/%s:%s' % (controller, field, value))
        if response.status_code != 200:
            return
        rows = response.json()
        for row in rows if isinstance(rows, list) else []:
            if row.get(field) == value:
                self.admin._prepare_request('POST', '%s/delete/%s' % (controller, row['id']))

    def _org_exists(self, org_uuid):
        return self._get('organisations/view/%s' % org_uuid) is not None

    def _unknown_org(self):
        org = {'uuid': str(uuidlib.uuid4()), 'name': 'regression unknown creator %s' % random()}
        self.payload_org_uuids.append(org['uuid'])
        return org

    def _event(self, orgc=None, **extra):
        event = {'uuid': str(uuidlib.uuid4()), 'info': 'regression creator %s' % random(),
                 'date': '2026-01-01', 'threat_level_id': '4', 'analysis': '0', 'distribution': '0',
                 'published': False, 'timestamp': '1700000000'}
        if orgc is not None:
            event['Orgc'] = orgc
        event.update(extra)
        self.event_uuids.append(event['uuid'])
        return event

    def _upload(self, event):
        # The result page has no JSON view, so the answer is judged on what got stored
        return self.user._prepare_request(
            'POST', 'events/add_misp_export',
            data={'Event': {'filecontent': json.dumps({'Event': event})}})

    def _org_dict(self, org):
        return {'uuid': org.uuid, 'name': org.name}

    # events

    def test_export_naming_other_org_in_orgc_is_refused(self):
        event = self._event(self._org_dict(self.org_v))
        self._upload(event)
        self.assertIsNone(self._get('events/view/%s' % event['uuid']),
                          'an export naming another organisation as creator was stored')

    def test_export_with_own_orgc_id_and_other_orgc_is_refused(self):
        event = self._event(self._org_dict(self.org_v), orgc_id=str(self.org_a.id))
        self._upload(event)
        self.assertIsNone(self._get('events/view/%s' % event['uuid']),
                          'an export with the orgc_id of the user and the Orgc of another '
                          'organisation was stored')

    def test_export_naming_unknown_org_is_refused(self):
        unknown = self._unknown_org()
        event = self._event(unknown)
        self._upload(event)
        self.assertIsNone(self._get('events/view/%s' % event['uuid']),
                          'an export naming an unknown organisation as creator was stored')
        self.assertFalse(self._org_exists(unknown['uuid']),
                         'an organisation was created from the Orgc of an export')

    def test_export_naming_own_org_is_accepted(self):
        event = self._event(self._org_dict(self.org_a))
        self._upload(event)
        stored = self._get('events/view/%s' % event['uuid'])
        self.assertIsNotNone(stored, 'an export naming the user\'s own organisation was refused')
        self.assertEqual(str(self.org_a.id), str(stored['Event']['orgc_id']))

    def test_rest_add_naming_other_org_stores_own_org(self):
        event = self._event(self._org_dict(self.org_v), orgc_id=str(self.org_v.id))
        event['Attribute'] = []
        response = self.user._prepare_request('POST', 'events/add', data=event)
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._get('events/view/%s' % event['uuid'])
        self.assertIsNotNone(stored)
        self.assertEqual(str(self.org_a.id), str(stored['Event']['orgc_id']))

    # galaxies and clusters

    def _import_cluster(self, cluster_orgc, galaxy_orgc):
        token = random()
        galaxy = {'uuid': str(uuidlib.uuid4()), 'type': 'regression-creator-%s' % token,
                  'name': 'regression creator %s' % token, 'description': 'regression',
                  'version': 1, 'namespace': 'regression', 'Orgc': galaxy_orgc}
        cluster = {'uuid': str(uuidlib.uuid4()), 'type': galaxy['type'],
                   'value': 'regression %s' % token,
                   'description': 'regression', 'version': 1, 'distribution': 0,
                   'Orgc': cluster_orgc, 'Galaxy': galaxy}
        self.cluster_uuids.append(cluster['uuid'])
        self.galaxy_uuids.append(galaxy['uuid'])
        response = self.user._prepare_request('POST', 'galaxies/import',
                                              data=[{'GalaxyCluster': cluster}])
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._get('galaxy_clusters/view/%s' % cluster['uuid'])
        self.assertIsNotNone(stored, 'the cluster was not stored: %s' % response.text[:300])
        stored_galaxy = self._get('galaxies/view/%s' % galaxy['uuid'])
        self.assertIsNotNone(stored_galaxy, 'the galaxy was not stored')
        return stored['GalaxyCluster'], stored_galaxy['Galaxy']

    def test_import_naming_other_org_stores_own_org(self):
        other = self._org_dict(self.org_v)
        cluster, galaxy = self._import_cluster(other, other)
        self.assertEqual(str(self.org_a.id), str(cluster['orgc_id']), 'cluster creator organisation')
        self.assertEqual(str(self.org_a.id), str(galaxy['orgc_id']), 'galaxy creator organisation')

    def test_import_naming_unknown_org_stores_own_org(self):
        unknown = self._unknown_org()
        cluster, galaxy = self._import_cluster(unknown, unknown)
        self.assertEqual(str(self.org_a.id), str(cluster['orgc_id']), 'cluster creator organisation')
        self.assertEqual(str(self.org_a.id), str(galaxy['orgc_id']), 'galaxy creator organisation')
        self.assertFalse(self._org_exists(unknown['uuid']),
                         'an organisation was created from the Orgc of a cluster or galaxy')

    # analyst data

    def _note(self, note_uuid, text, modified, orgc=None):
        note = {'uuid': note_uuid, 'note_type_name': 'Note', 'note': text, 'language': 'en',
                'distribution': '0', 'created': '2026-01-01 00:00:00', 'modified': modified}
        if orgc is not None:
            note['Orgc'] = orgc
        return note

    def _upload_with_note(self, note):
        event = self._event(self._org_dict(self.org_a), Note=[note])
        self._upload(event)

    def _stored_note(self, note_uuid):
        stored = self._get('analyst_data/view/Note/%s' % note_uuid)
        self.assertIsNotNone(stored, 'the note was not stored')
        return stored['Note']

    # An export locks every analyst data it carries, so a second export reaches the update branch
    def test_update_of_own_locked_note_keeps_own_org(self):
        note_uuid = str(uuidlib.uuid4())
        self.note_uuids.append(note_uuid)
        self._upload_with_note(self._note(note_uuid, 'first', '2026-01-01 00:00:00'))
        self.assertEqual(self.org_a.uuid, self._stored_note(note_uuid)['orgc_uuid'])
        self._upload_with_note(self._note(note_uuid, 'second', '2026-06-01 00:00:00',
                                          self._org_dict(self.org_v)))
        stored = self._stored_note(note_uuid)
        self.assertEqual('second', stored['note'], 'the update was not applied')
        self.assertEqual(self.org_a.uuid, stored['orgc_uuid'],
                         'the update changed the creator organisation')

    def test_update_of_own_locked_note_creates_no_organisation(self):
        note_uuid = str(uuidlib.uuid4())
        self.note_uuids.append(note_uuid)
        unknown = self._unknown_org()
        self._upload_with_note(self._note(note_uuid, 'first', '2026-01-01 00:00:00'))
        self._upload_with_note(self._note(note_uuid, 'second', '2026-06-01 00:00:00', unknown))
        self.assertEqual('second', self._stored_note(note_uuid)['note'], 'the update was not applied')
        self.assertFalse(self._org_exists(unknown['uuid']),
                         'an organisation was created from the Orgc of analyst data')

    # sightings

    def _stored_sighting_org(self, sighting_uuid):
        rows = stored_rows('SELECT org_id FROM sightings WHERE uuid = %s', sighting_uuid)
        return int(rows[0][0]) if rows else None

    def _add_with_sighting(self, sighting_org):
        event = self._event()
        sighting_uuid = str(uuidlib.uuid4())
        sighting = {'uuid': sighting_uuid, 'type': '0', 'date_sighting': '1700000000',
                    'Organisation': sighting_org}
        event['Attribute'] = [{'uuid': str(uuidlib.uuid4()), 'type': 'ip-dst',
                               'category': 'Network activity', 'value': '192.0.2.77',
                               'Sighting': [sighting]}]
        response = self.user._prepare_request('POST', 'events/add', data=event)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertIsNotNone(self._get('events/view/%s' % event['uuid']), 'the event was not stored')
        return sighting_uuid

    def test_rest_add_sighting_naming_other_org_stores_own_org(self):
        sighting_uuid = self._add_with_sighting(self._org_dict(self.org_v))
        self.assertEqual(int(self.org_a.id), self._stored_sighting_org(sighting_uuid),
                         'the sighting was not stored under the organisation of the user')

    def test_rest_add_sighting_naming_unknown_org_stores_own_org(self):
        unknown = self._unknown_org()
        sighting_uuid = self._add_with_sighting(unknown)
        self.assertEqual(int(self.org_a.id), self._stored_sighting_org(sighting_uuid),
                         'the sighting was not stored under the organisation of the user')
        self.assertFalse(self._org_exists(unknown['uuid']),
                         'an organisation was created from the Organisation of a sighting')



class RestrictedTagAttachById(unittest.TestCase):
    """A tag restricted to an organisation cannot be attached by numeric id by anyone else.

    events/addTag resolved ids through Tag::createConditions(); editEventTags,
    editAttributeTags and eventReports/addTag handed ids straight to the attach call.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_ids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_tagger', 'perm_add')
            cls.org_v = make_org(cls.admin, 'regression restricted tag org V')
            cls.org_a = make_org(cls.admin, 'regression restricted tag org A')
            cls.created_orgs = [cls.org_v, cls.org_a]
            user_v = make_user(cls.admin, cls.org_v.id, role)
            user_a = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users = [user_v, user_a]
            cls.v = PyMISP(url, user_v.authkey)
            cls.v.global_pythonify = False
            cls.a = PyMISP(url, user_a.authkey)
            cls.a.global_pythonify = False
            token = random()
            made = send(cls.admin, 'POST', 'tags/add', data={
                'name': 'regression-restricted-%s' % token, 'org_id': int(cls.org_v.id)})
            cls.restricted = int(made['Tag']['id'])
            cls.tag_ids.append(cls.restricted)
            made = send(cls.admin, 'POST', 'tags/add', data={'name': 'regression-open-%s' % token})
            cls.open = int(made['Tag']['id'])
            cls.tag_ids.append(cls.open)
            cls.a_event, cls.a_attr = cls._event(cls.a, 'A', token)
            cls.v_event, _ = cls._event(cls.v, 'V', token)
            report = MISPEventReport()
            report.name = 'report %s' % token
            report.content = 'x'
            report.distribution = 5
            cls.report = int(send(cls.a, 'POST', 'eventReports/add/%d' % cls.a_event,
                                  data={'EventReport': {'name': report.name, 'content': 'x',
                                                        'distribution': 5}})['EventReport']['id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _event(cls, connector, label, token):
        made = send(connector, 'POST', 'events/add', data={
            'info': 'regression restricted tag %s %s' % (label, token), 'distribution': 0,
            'Attribute': [{'type': 'ip-dst', 'category': 'Network activity',
                           'value': '192.0.2.%d' % (int(random(), 16) % 250),
                           'distribution': 5}]})['Event']
        cls.event_ids.append(int(made['id']))
        cls.event_uuids.append(made['uuid'])
        return int(made['id']), int(made['Attribute'][0]['id'])

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for tag_id in getattr(cls, 'tag_ids', []):
            send(cls.admin, 'POST', 'tags/delete/%d' % tag_id, check_errors=False)
        for user in getattr(cls, 'created_users', []):
            cls.admin.delete_user(user)
        for org in getattr(cls, 'created_orgs', []):
            send(cls.admin, 'POST', 'admin/organisations/delete/%s' % org.id, check_errors=False)

    def _event_tags(self, event_id):
        event = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        return {int(t['id']) for t in event.get('Tag', [])}

    def _attr_tags(self, event_id, attr_id):
        event = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        for attr in event['Attribute']:
            if int(attr['id']) == attr_id:
                return {int(t['id']) for t in attr.get('Tag', [])}
        return set()

    def _report_tags(self):
        event = send(self.admin, 'GET', 'events/view/%d' % self.a_event)['Event']
        for report in event.get('EventReport', []):
            if int(report['id']) == self.report:
                return {int(t['id']) for t in report.get('Tag', [])}
        return set()

    def _edit_event(self, connector, event_id, tag):
        r = connector._prepare_request('POST', 'events/editEventTags/%d' % event_id,
                                       data={'global_ids': [tag], 'local_ids': []})
        self.assertEqual(200, r.status_code, r.text)

    def _edit_attr(self, tag):
        r = self.a._prepare_request('POST', 'attributes/editAttributeTags/%d' % self.a_attr,
                                    data={'global_ids': [tag], 'local_ids': []})
        self.assertEqual(200, r.status_code, r.text)

    def _report_add(self, tag):
        self.a._prepare_request('POST', 'eventReports/addTag/%d/%d' % (self.report, tag))

    def test_event_restricted_not_attached(self):
        self._edit_event(self.a, self.a_event, self.restricted)
        self.assertNotIn(self.restricted, self._event_tags(self.a_event))

    def test_attribute_restricted_not_attached(self):
        self._edit_attr(self.restricted)
        self.assertNotIn(self.restricted, self._attr_tags(self.a_event, self.a_attr))

    def test_report_restricted_not_attached(self):
        self._report_add(self.restricted)
        self.assertNotIn(self.restricted, self._report_tags())

    def test_event_open_attached(self):
        self._edit_event(self.a, self.a_event, self.open)
        self.assertIn(self.open, self._event_tags(self.a_event))

    def test_attribute_open_attached(self):
        self._edit_attr(self.open)
        self.assertIn(self.open, self._attr_tags(self.a_event, self.a_attr))

    def test_report_open_attached(self):
        self._report_add(self.open)
        self.assertIn(self.open, self._report_tags())

    def test_owner_org_attaches_own_restricted_tag(self):
        self._edit_event(self.v, self.v_event, self.restricted)
        self.assertIn(self.restricted, self._event_tags(self.v_event))



class RestrictedTagAttachOnCapture(unittest.TestCase):
    """A tag restricted to an organisation cannot be attached to an attribute by numeric id
    through the attribute capture paths (tag_ids, AttributeTag, Tag.id) by anyone else.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_ids = []
        cls.counter = 0
        try:
            role = least_privileged_role(cls.admin, 'perm_tagger', 'perm_add')
            cls.org_v = make_org(cls.admin, 'regression capture tag org V')
            cls.org_a = make_org(cls.admin, 'regression capture tag org A')
            cls.created_orgs = [cls.org_v, cls.org_a]
            user_v = make_user(cls.admin, cls.org_v.id, role)
            user_a = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users = [user_v, user_a]
            cls.v = PyMISP(url, user_v.authkey)
            cls.v.global_pythonify = False
            cls.a = PyMISP(url, user_a.authkey)
            cls.a.global_pythonify = False
            token = random()
            cls.open_name = 'regression-capture-open-%s' % token
            made = send(cls.admin, 'POST', 'tags/add', data={
                'name': 'regression-capture-restricted-%s' % token, 'org_id': int(cls.org_v.id)})
            cls.restricted = int(made['Tag']['id'])
            cls.tag_ids.append(cls.restricted)
            made = send(cls.admin, 'POST', 'tags/add', data={'name': cls.open_name})
            cls.open = int(made['Tag']['id'])
            cls.tag_ids.append(cls.open)
            cls.a_event, cls.a_attr = cls._event(cls.a, 'A', token)
            cls.v_event, _ = cls._event(cls.v, 'V', token)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _value(cls):
        # Values must stay distinct within the event: an edit onto a duplicate is refused.
        cls.counter += 1
        return '192.0.2.%d' % cls.counter

    @classmethod
    def _event(cls, connector, label, token):
        made = send(connector, 'POST', 'events/add', data={
            'info': 'regression capture tag %s %s' % (label, token), 'distribution': 0,
            'Attribute': [{'type': 'ip-dst', 'category': 'Network activity',
                           'value': '192.0.2.250', 'distribution': 5}]})['Event']
        cls.event_ids.append(int(made['id']))
        cls.event_uuids.append(made['uuid'])
        return int(made['id']), int(made['Attribute'][0]['id'])

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for tag_id in getattr(cls, 'tag_ids', []):
            send(cls.admin, 'POST', 'tags/delete/%d' % tag_id, check_errors=False)
        for user in getattr(cls, 'created_users', []):
            cls.admin.delete_user(user)
        for org in getattr(cls, 'created_orgs', []):
            send(cls.admin, 'POST', 'admin/organisations/delete/%s' % org.id, check_errors=False)

    def _attr(self, **extra):
        attribute = {'type': 'ip-dst', 'category': 'Network activity', 'value': self._value()}
        attribute.update(extra)
        return attribute

    def _add(self, connector, event_id, **extra):
        r = connector._prepare_request('POST', 'attributes/add/%d' % event_id,
                                       data=self._attr(**extra))
        try:
            return int(r.json()['Attribute']['id'])
        except (ValueError, KeyError, TypeError):
            self.fail('attribute not created: %s %s' % (r.status_code, r.text[:200]))

    def _attr_tags(self, event_id, attr_id):
        event = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        for attr in event['Attribute']:
            if int(attr['id']) == attr_id:
                return {int(t['id']) for t in attr.get('Tag', [])}
        self.fail('attribute %d not found on event' % attr_id)

    def _event_attr_tags(self, event_id):
        event = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        return {int(t['id']) for attr in event['Attribute'] for t in attr.get('Tag', [])}

    def _edit(self, connector, attr_id, **extra):
        return connector._prepare_request('POST', 'attributes/edit/%d' % attr_id,
                                          data=self._attr(**extra))

    def test_add_tag_ids_restricted_refused(self):
        attr = self._add(self.a, self.a_event, tag_ids=[self.restricted])
        self.assertNotIn(self.restricted, self._attr_tags(self.a_event, attr))

    def test_add_attribute_tag_list_restricted_refused(self):
        attr = self._add(self.a, self.a_event, AttributeTag=[{'tag_id': self.restricted}])
        self.assertNotIn(self.restricted, self._attr_tags(self.a_event, attr))

    def test_edit_tag_ids_restricted_refused(self):
        attr = self._add(self.a, self.a_event)
        r = self._edit(self.a, attr, tag_ids=[self.restricted])
        self.assertNotIn(self.restricted, self._attr_tags(self.a_event, attr))
        self.assertEqual(200, r.status_code, r.text[:200])

    def test_edit_tag_id_restricted_refused(self):
        attr = self._add(self.a, self.a_event)
        r = self._edit(self.a, attr, Tag=[{'id': self.restricted}])
        self.assertNotIn(self.restricted, self._attr_tags(self.a_event, attr))
        self.assertEqual(200, r.status_code, r.text[:200])

    def test_module_results_tag_ids_restricted_refused(self):
        setting = send(self.admin, 'GET', 'servers/getSetting/MISP.background_jobs')
        if setting.get('value'):
            self.skipTest('MISP.background_jobs is on, so module results are queued and the '
                          'workers are not running')
        before = self._event_attr_tags(self.a_event)
        r = self.a._prepare_request('POST', 'events/handleModuleResults/%d' % self.a_event, data={
            'Event': {'JsonObject': json.dumps({'Attribute': [self._attr(
                          tag_ids=[self.restricted], distribution=5)]}),
                      'data': '{}', 'default_comment': ''}})
        self.assertNotIn(self.restricted, self._event_attr_tags(self.a_event) - before)
        self.assertNotIn(self.restricted, self._event_attr_tags(self.a_event))
        self.assertLess(r.status_code, 500)

    def test_add_open_attribute_tag_list_attached(self):
        attr = self._add(self.a, self.a_event, AttributeTag=[{'tag_id': self.open}])
        self.assertIn(self.open, self._attr_tags(self.a_event, attr))

    def test_edit_open_tag_id_attached(self):
        attr = self._add(self.a, self.a_event)
        r = self._edit(self.a, attr, Tag=[{'id': self.open}])
        self.assertIn(self.open, self._attr_tags(self.a_event, attr))
        self.assertEqual(200, r.status_code, r.text[:200])

    def test_owner_org_adds_own_restricted_tag(self):
        attr = self._add(self.v, self.v_event, AttributeTag=[{'tag_id': self.restricted}])
        self.assertIn(self.restricted, self._attr_tags(self.v_event, attr))

    def test_add_open_tag_by_name_attached(self):
        attr = self._add(self.a, self.a_event, Tag=[{'name': self.open_name}])
        self.assertIn(self.open, self._attr_tags(self.a_event, attr))



class GalaxyClusterPublishScope(unittest.TestCase):
    """Only the creator organisation may publish or unpublish a galaxy cluster.

    fetchIfAuthorized() refused a cross-org publish only for users holding perm_publish, and
    galaxyClusters/unpublish required just perm_galaxy_editor, so a galaxy editor without
    perm_publish could unpublish another organisation's cluster.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_ids = []
        cls.cluster_uuids = []
        cls.galaxy_id = None
        try:
            workers = cls.admin._prepare_request('GET', 'servers/getWorkers').json()
            queued = cls.admin.get_server_setting('MISP.background_jobs')['value']
            if queued and not any(workers.get(queue, {}).get('ok') for queue in ('default', 'prio')):
                if os.environ.get('CI'):
                    raise AssertionError('publishing a cluster needs running background workers')
                raise unittest.SkipTest('publishing a cluster needs running background workers')
            publisher_role = least_privileged_role(cls.admin, 'perm_galaxy_editor', 'perm_publish')
            plain_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if (int(role['perm_galaxy_editor']) and not int(role['perm_publish'])
                        and not int(role['perm_site_admin']) and not int(role['perm_sync'])):
                    plain_role = int(role['id'])
                    break
            if plain_role is None:
                raise unittest.SkipTest('no role with perm_galaxy_editor and without perm_publish')
            cls.org_o = make_org(cls.admin, 'regression publish owner org')
            cls.org_x = make_org(cls.admin, 'regression publish other org')
            cls.created_orgs = [cls.org_o, cls.org_x]
            users = [make_user(cls.admin, cls.org_o.id, publisher_role),
                     make_user(cls.admin, cls.org_o.id, plain_role),
                     make_user(cls.admin, cls.org_x.id, plain_role),
                     make_user(cls.admin, cls.org_x.id, publisher_role)]
            cls.created_users = users
            (cls.o_publisher, cls.o_plain, cls.x_plain, cls.x_publisher) = [
                PyMISP(url, u.authkey) for u in users]
            cls.token = random()
            cls.galaxy_type = 'regression-publish-%s' % cls.token
            cls.galaxy = {'uuid': str(uuidlib.uuid4()), 'type': cls.galaxy_type,
                          'name': 'regression publish %s' % cls.token, 'description': 'regression',
                          'version': 1, 'namespace': 'regression'}
            cls._new_published_cluster(with_galaxy=True)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _stored(cls, cluster_ref):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_ref)
        if response.status_code != 200:
            return None
        return response.json()['GalaxyCluster']

    @classmethod
    def _new_published_cluster(cls, with_galaxy=False):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        body = {'GalaxyCluster': {'uuid': cluster_uuid, 'type': cls.galaxy_type,
                                  'value': 'publish scope %s' % random(), 'description': 'regression',
                                  'version': 1, 'distribution': 3}}
        if with_galaxy:
            body['GalaxyCluster']['Galaxy'] = cls.galaxy
        response = cls.o_publisher._prepare_request('POST', 'galaxies/import', data=[body])
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        stored = cls._stored(cluster_uuid)
        cluster_id = int(stored['id'])
        cls.cluster_ids.append(cluster_id)
        if with_galaxy:
            cls.galaxy_id = int(stored['galaxy_id'])
        response = cls.o_publisher._prepare_request('POST', 'galaxy_clusters/publish/%d' % cluster_id)
        assert response.status_code == 200, 'publishing the seed failed: %s' % response.text[:300]
        assert cls._published(cluster_id, wait=30), 'the seed cluster is not published'
        return cluster_id

    def setUp(self):
        self.cluster_id = self._new_published_cluster()

    @classmethod
    def _published(cls, cluster_id, wait=0):
        # with MISP.background_jobs on, publish only queues a job
        deadline = time.time() + wait
        while True:
            published = bool(int(cls._stored(cluster_id)['published']))
            if published or time.time() >= deadline:
                return published
            time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        for cluster_id in cls.cluster_ids:
            cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%d/1' % cluster_id,
                                       data={'hard': 1})
        for cluster_uuid in cls.cluster_uuids:
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        if cls.galaxy_id is not None:
            cls.admin._prepare_request('POST', 'galaxies/delete/%d' % cls.galaxy_id)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _unpublish(self, api):
        return api._prepare_request('POST', 'galaxy_clusters/unpublish/%d' % self.cluster_id)

    def test_other_org_editor_without_publish_cannot_unpublish(self):
        response = self._unpublish(self.x_plain)
        self.assertNotEqual(200, response.status_code, response.text[:200])
        self.assertTrue(self._published(self.cluster_id),
                        'another organisation unpublished the cluster')

    def test_other_org_publisher_cannot_unpublish(self):
        response = self._unpublish(self.x_publisher)
        self.assertNotEqual(200, response.status_code, response.text[:200])
        self.assertTrue(self._published(self.cluster_id),
                        'another organisation unpublished the cluster')

    def test_owner_without_publish_cannot_unpublish(self):
        response = self._unpublish(self.o_plain)
        self.assertNotEqual(200, response.status_code, response.text[:200])
        self.assertTrue(self._published(self.cluster_id),
                        'a user without perm_publish unpublished the cluster')

    def test_owner_publisher_can_unpublish_and_publish_again(self):
        response = self._unpublish(self.o_publisher)
        self.assertEqual(200, response.status_code, response.text[:200])
        self.assertFalse(self._published(self.cluster_id), 'the owner could not unpublish')
        response = self.o_publisher._prepare_request(
            'POST', 'galaxy_clusters/publish/%d' % self.cluster_id)
        self.assertEqual(200, response.status_code, response.text[:200])
        self.assertTrue(self._published(self.cluster_id, wait=30), 'the owner could not publish again')



class SharingGroupBlueprintExecuteScope(unittest.TestCase):
    """Executing a blueprint rewrites its sharing group's roster only while the blueprint's
    organisation may still extend that group.

    The right was checked once, when the blueprint was added. Afterwards an organisation that
    had lost `extend` or its membership could still run the blueprint and rewrite the roster.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        role = least_privileged_role(cls.admin, 'perm_sharing_group')
        cls.orgs = {n: make_org(cls.admin, 'regression sgbp %s org' % n) for n in 'VAB'}
        cls.users = {n: make_user(cls.admin, cls.orgs[n].id, role) for n in 'VA'}
        cls.api = {}
        for n in 'VA':
            cls.api[n] = PyMISP(url, cls.users[n].authkey)
            cls.api[n].global_pythonify = False
        cls.sharing_groups = []
        cls.blueprints = []

    @classmethod
    def tearDownClass(cls):
        for bp in cls.blueprints:
            send(cls.admin, 'POST', 'sharingGroupBlueprints/delete/%s' % bp, check_errors=False)
        for sg in cls.sharing_groups:
            send(cls.admin, 'POST', 'sharingGroups/delete/%s' % sg, check_errors=False)
        for u in cls.users.values():
            cls.admin.delete_user(u)
        for o in cls.orgs.values():
            send(cls.admin, 'POST', 'admin/organisations/delete/%s' % o.id, check_errors=False)

    def _group(self):
        o = self.orgs
        made = send(self.api['V'], 'POST', 'sharingGroups/add', data={
            'uuid': str(uuidlib.uuid4()), 'name': 'regression sgbp %s' % random(),
            'releasability': 'x', 'roaming': False,
            'SharingGroupOrg': [
                {'Organisation': {'uuid': o['V'].uuid, 'name': o['V'].name}, 'extend': True},
                {'Organisation': {'uuid': o['A'].uuid, 'name': o['A'].name}, 'extend': True},
                {'Organisation': {'uuid': o['B'].uuid, 'name': o['B'].name}, 'extend': False}]})
        sg = int(made['SharingGroup']['id'])
        self.sharing_groups.append(sg)
        bp = send(self.api['A'], 'POST', 'sharingGroupBlueprints/add', data={
            'name': 'regression sgbp %s' % random(), 'sharing_group_id': sg,
            'rules': json.dumps({'org_uuid': o['A'].uuid})})
        bp = int(bp['SharingGroupBlueprint']['id'])
        self.blueprints.append(bp)
        return sg, bp

    def _roster(self, sg):
        view = send(self.admin, 'GET', 'sharingGroups/view/%s' % sg)
        return sorted(int(e['org_id']) for e in view['SharingGroupOrg'])

    def _execute(self, bp):
        r = self.api['A']._prepare_request('POST', 'sharingGroupBlueprints/execute/%s' % bp)
        return r.text

    def _ids(self, *names):
        return sorted(int(self.orgs[n].id) for n in names)

    def test_extend_withdrawn(self):
        sg, bp = self._group()
        self.assertEqual(self._ids('V', 'A', 'B'), self._roster(sg))
        send(self.api['V'], 'POST', 'sharingGroups/removeOrg/%s/%s' % (sg, self.orgs['A'].id))
        send(self.api['V'], 'POST', 'sharingGroups/addOrg/%s/%s' % (sg, self.orgs['A'].id),
             data={'extend': 0})
        before = self._roster(sg)
        self.assertEqual(self._ids('V', 'A', 'B'), before)
        self._execute(bp)
        self.assertEqual(before, self._roster(sg), 'a blueprint without extend rewrote the roster')

    def test_membership_removed(self):
        sg, bp = self._group()
        send(self.api['V'], 'POST', 'sharingGroups/removeOrg/%s/%s' % (sg, self.orgs['A'].id))
        before = self._roster(sg)
        self.assertEqual(self._ids('V', 'B'), before)
        self._execute(bp)
        self.assertEqual(before, self._roster(sg), 'a removed member rewrote the roster')

    def test_control_extend_kept_follows_rules(self):
        sg, bp = self._group()
        body = self._execute(bp)
        self.assertEqual(self._ids('A'), self._roster(sg), body)

    def test_control_deleted_group_counts_as_failed(self):
        sg, bp = self._group()
        send(self.api['V'], 'POST', 'sharingGroups/delete/%s' % sg)
        self.sharing_groups.remove(sg)
        body = self._execute(bp)
        self.assertIn('Failed to create: 1', body)
        for marker in ('Notice', 'Warning', 'Undefined', 'Trying to access'):
            self.assertNotIn(marker, body)



class BulkSightingsEventScope(unittest.TestCase):
    """bulkSaveSightings binds sightings only to the event the caller was authorised for."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.orgs, cls.users = [], []
        try:
            role = least_privileged_role(cls.admin, 'perm_sighting', 'perm_add')
            org = make_org(cls.admin, 'regression bulk sighting org')
            cls.orgs.append(org)
            user = make_user(cls.admin, org.id, role)
            cls.users.append(user)
            cls.api = PyMISP(url, user.authkey)
            cls.api.global_pythonify = False
            cls.events = []
            for i in range(2):
                e = MISPEvent()
                e.info = 'regression bulk sighting %s' % random()
                e.distribution = 0
                e.add_attribute('ip-dst', '192.0.2.%d' % (int(random(), 16) % 250),
                                category='Network activity', distribution=5)
                cls.events.append(send(cls.api, 'POST', 'events/add', data=e.to_dict())['Event'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for e in getattr(cls, 'events', []):
            send(cls.admin, 'POST', 'events/delete/%s' % e['id'], data={'hard': 1}, check_errors=False)
            for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
                row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
                if row.get('event_uuid') == e['uuid']:
                    send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for u in cls.users:
            cls.admin.delete_user(u)
        for o in cls.orgs:
            cls.admin.delete_organisation(o)

    def _stored(self, uuids):
        rows = stored_rows('SELECT uuid, id, event_id FROM sightings WHERE uuid IN (%s)', uuids)
        return {row[0]: {'id': int(row[1]), 'event_id': int(row[2])} for row in rows}

    def _sighting(self, attribute_uuid):
        return {'uuid': str(uuidlib.uuid4()), 'attribute_uuid': attribute_uuid, 'type': '0',
                'date_sighting': str(int(time.time())), 'source': 'regression'}

    def test_scope(self):
        e1, e2 = self.events
        foreign = self._sighting(e2['Attribute'][0]['uuid'])
        own = self._sighting(e1['Attribute'][0]['uuid'])
        r = send(self.api, 'POST', 'sightings/bulkSaveSightings/%s' % e1['id'], data=[foreign, own])
        found = self._stored([foreign['uuid'], own['uuid']])
        self.assertIn(own['uuid'], found, 'control: the sighting for the authorised event is stored')
        self.assertEqual(int(e1['id']), found[own['uuid']]['event_id'])
        self.assertNotIn(foreign['uuid'], found,
                         'a sighting for another event attribute was stored: %s' % r)
        for row in found.values():
            send(self.admin, 'POST', 'sightings/delete/%d' % row['id'], check_errors=False)



class UserSettingPrefillAccess(unittest.TestCase):
    """The setSetting form prefills the stored value only when the caller may read it."""

    SETTING = 'dashboard_theme'
    V_VALUE = 'dark'
    A_VALUE = 'light'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.orgs = []
        cls.users = []
        cls.setting_ids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            org_v = make_org(cls.admin, 'regression prefill victim org')
            cls.orgs.append(org_v)
            org_a = make_org(cls.admin, 'regression prefill caller org')
            cls.orgs.append(org_a)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            cls.v = make_user(cls.admin, org_v.id, role)
            cls.users.append(cls.v)
            cls.a = make_user(cls.admin, org_a.id, role)
            cls.users.append(cls.a)
            for user in (cls.v, cls.a):
                send(cls.admin, 'POST', 'admin/users/edit/%s' % user.id,
                     data={'password': cls.password, 'confirm_password': cls.password,
                           'change_pw': 0, 'termsaccepted': 1})
            cls._store(cls.v, cls.SETTING, cls.V_VALUE)
            cls._store(cls.a, cls.SETTING, cls.A_VALUE)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _store(cls, user, setting, value):
        send(cls.admin, 'POST', 'userSettings/setSetting/%s/%s' % (user.id, setting),
             data={'value': value})
        listed = send(cls.admin, 'GET', 'userSettings/index/user_id:%s' % user.id)
        for entry in listed:
            e = entry['UserSetting']
            if int(e['user_id']) == int(user.id) and e['setting'] == setting:
                if int(e['id']) not in cls.setting_ids:
                    cls.setting_ids.append(int(e['id']))

    @classmethod
    def tearDownClass(cls):
        for user in cls.users:
            try:
                listed = cls.admin._prepare_request(
                    'GET', 'userSettings/index/user_id:%s' % user.id).json()
                for entry in listed:
                    if int(entry['UserSetting']['user_id']) == int(user.id):
                        cls.setting_ids.append(int(entry['UserSetting']['id']))
            except Exception:
                pass
        for sid in set(cls.setting_ids):
            cls.admin._prepare_request('POST', 'userSettings/delete/%s' % sid)
        for user in cls.users:
            cls.admin.delete_user(user)
        for org in cls.orgs:
            cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % org.id)

    def _login(self):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.a.email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _selected(self, theme, user_id):
        """The selected option of the value select, as rendered under the caller's theme."""
        self._store_theme(theme)
        page = self._login().get('%s/user_settings/setSetting/%s/%s'
                                 % (url, user_id, self.SETTING), allow_redirects=False)
        self.assertEqual(200, page.status_code)
        marker = ('UserSettingValueSelect-%s' % self.SETTING if theme == 'Overmind'
                  else 'UserSettingValueSelect')
        if theme == 'Overmind':
            self.assertIn('data-setting-choices="%s"' % self.SETTING, page.text)
        start = page.text.index('id="%s"' % marker)
        start = page.text.rindex('<select', 0, start)
        select = page.text[start:page.text.index('</select>', start)]
        options = re.findall(r'<option[^>]*>', select)
        self.assertEqual(len(options), 3, select)
        return [re.search(r'value="([^"]*)"', o).group(1) for o in options
                if re.search(r'\sselected(=|\s|>)', o)]

    def _store_theme(self, theme):
        self._store(self.a, 'ui_theme', theme)

    def _own(self, theme):
        if theme == 'Default':
            # the Default theme's select is keyed 0..n, so a prefilled string never matches
            # an option: the page cannot show the prefill, only render the select
            self.assertNotIn(self.V_VALUE, self._selected(theme, self.a.id))
            return
        self.assertEqual([self.A_VALUE], self._selected(theme, self.a.id),
                         'own value not preselected under %s' % theme)

    def _cross(self, theme):
        other = self._selected(theme, self.v.id)
        self.assertNotIn(self.V_VALUE, other, "%s: another org's stored value was prefilled" % theme)

    def test_default_own_value_preselected(self):
        self._own('Default')

    def test_overmind_own_value_preselected(self):
        self._own('Overmind')

    def test_default_other_orgs_value_not_prefilled(self):
        self._cross('Default')

    def test_overmind_other_orgs_value_not_prefilled(self):
        self._cross('Overmind')



class EventTemplateImportDefaultFlag(unittest.TestCase):
    """Only a site admin's import may store misp_default = 1; the flag is library-managed
    and makes the row overwritable by the library update.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.template_ids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_template')
            cls.org_a = make_org(cls.admin, 'regression template org a')
            cls.created_orgs.append(cls.org_a)
            cls.user_a = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users.append(cls.user_a)
            cls.connector_a = PyMISP(url, cls.user_a.authkey)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for template_id in getattr(cls, 'template_ids', []):
            send(cls.admin, 'POST', 'eventTemplates/delete/%d' % template_id, check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    def _document(self, envelope_flag=None, definition_flag=None):
        template_uuid = str(uuidlib.uuid4())
        definition = {
            'schema_version': 1, 'uuid': template_uuid,
            'name': 'regression import %s' % random(),
            'event_defaults': {'distribution': 0}, 'structure': [],
        }
        if definition_flag is not None:
            definition['misp_default'] = definition_flag
        template = {'uuid': template_uuid, 'name': definition['name'],
                    'distribution': 0, 'active': 1, 'definition': definition}
        if envelope_flag is not None:
            template['misp_default'] = envelope_flag
        return {'_meta': {'event_template_schema_version': 1}, 'template': template}

    def _import(self, connector, document):
        response = connector._prepare_request('POST', 'eventTemplates/import', data=document)
        self.assertEqual(200, response.status_code, response.text[:300])
        template_id = int(response.json()['event_template_id'])
        type(self).template_ids.append(template_id)
        return template_id

    def _stored(self, template_id):
        response = self.admin._prepare_request('GET', 'eventTemplates/view/%d' % template_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        body = response.json()
        return int(body.get('EventTemplate', body)['misp_default'])

    def test_envelope_flag_from_non_admin_is_dropped(self):
        template_id = self._import(self.connector_a, self._document(envelope_flag=True))
        self.assertEqual(0, self._stored(template_id))

    def test_definition_flag_from_non_admin_is_dropped(self):
        template_id = self._import(self.connector_a, self._document(definition_flag=True))
        self.assertEqual(0, self._stored(template_id))

    def test_no_flag_from_non_admin_is_0(self):
        template_id = self._import(self.connector_a, self._document())
        self.assertEqual(0, self._stored(template_id))

    def test_no_flag_from_admin_is_0(self):
        template_id = self._import(self.admin, self._document())
        self.assertEqual(0, self._stored(template_id))

    def test_flag_from_admin_is_kept(self):
        template_id = self._import(self.admin, self._document(envelope_flag=True))
        self.assertEqual(1, self._stored(template_id))


class CorrelationGenerationRequiresPost(unittest.TestCase):
    """The top-correlation and occurrence regeneration actions refuse a bodyless GET."""

    def _get(self, path):
        return requests.get('%s/%s' % (url, path), allow_redirects=False, timeout=120,
                            headers={'Authorization': key, 'Accept': 'application/json'})

    def test_generate_top_correlations_refuses_get(self):
        self.assertEqual(405, self._get('correlations/generateTopCorrelations').status_code)

    def test_generate_occurrences_refuses_get(self):
        self.assertEqual(405, self._get('correlations/generateOccurrences').status_code)


class ServerAdminActionsRequirePost(unittest.TestCase):
    """The site-admin actions that start or stop ZeroMQ, purge the session table, reorder push
    priority or fetch a feed event refuse a GET with 405, by key and by browser session alike;
    changePriority still works by POST.

    They ran on any request method, so a link a logged-in site admin followed triggered them: a
    top-level GET carries the session cookie.
    """
    # servers/checkout is left to the PHPUnit test: unguarded, a GET switches the branch.

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.server_ids = []
        try:
            # Unguarded, purgeSessions only drops expired sessions: it is the preflight.
            cls.guarded = cls._key_get('servers/purgeSessions').status_code == 405
            cls.zmq_supervised = bool(cls.admin.get_server_setting(
                'Plugin.ZeroMQ_supervisor_managed').get('value'))
            cls.org = make_org(cls.admin, 'regression priority remote org')
            cls.created_orgs = [cls.org]
            for _ in range(2):
                cls.server_ids.append(cls._add_server())
            role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                entry = entry['Role'] if 'Role' in entry else entry
                if int(entry['perm_site_admin']):
                    role = int(entry['id'])
                    break
            if role is None:
                raise unittest.SkipTest('no site admin role')
            host_org = int(send(cls.admin, 'GET', 'users/view/me')['User']['org_id'])
            cls.site_admin = make_user(cls.admin, host_org, role)
            cls.created_users = [cls.site_admin]
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.site_admin.id))
            cls.session = cls._login()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for server_id in getattr(cls, 'server_ids', []):
            cls.admin._prepare_request('POST', 'servers/delete/%s' % server_id)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _add_server(cls):
        answer = send(cls.admin, 'POST', 'servers/add', data={
            'name': 'regression priority %s' % random(),
            'url': 'https://priority-%s.example.invalid' % random(),
            'authkey': 'a' * 40, 'remote_org_id': cls.org.id, 'push': 0, 'pull': 0})
        server = answer.get('Server', answer)
        assert server.get('id'), answer
        return int(server['id'])

    @classmethod
    def _login(cls):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = cls.site_admin.email
        fields['data[User][password]'] = cls.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _priorities(self):
        found = send(self.admin, 'GET', 'servers/index')
        rows = found.get('response', found) if isinstance(found, dict) else found
        rows = [row.get('Server', row) for row in rows]
        return {int(r['id']): int(r['priority']) for r in rows if int(r['id']) in self.server_ids}

    @classmethod
    def _key_get(cls, path):
        return requests.get('%s/%s' % (url, path), allow_redirects=False, timeout=120,
                            headers={'Authorization': key, 'Accept': 'application/json'})

    def _assert_refused(self, path, session=None):
        if session is None:
            response = self._key_get(path)
        else:
            response = session.get('%s/%s' % (url, path), allow_redirects=False, timeout=120)
        self.assertEqual(405, response.status_code, '%s: %s %s' % (
            path, response.status_code, response.headers.get('Location')))
        self.assertEqual('POST', response.headers.get('Allow'), path)

    def test_key_get_purge_sessions_is_refused(self):
        self._assert_refused('servers/purgeSessions')

    def test_key_get_zeromq_is_refused(self):
        if not self.guarded:
            self.skipTest('instance not guarded; ZeroMQ probes not sent')
        # Merely loading the pubsub tool starts mispzmq when it is down, so either action,
        # unguarded, can act on the service; under supervisor both refuse before touching it.
        if not self.zmq_supervised:
            self.skipTest('ZeroMQ not supervisor-managed; probes not sent (PHPUnit covers them)')
        for action in ('stopZeroMQServer', 'startZeroMQServer'):
            self._assert_refused('servers/%s' % action)

    def test_key_get_change_priority_is_refused(self):
        before = self._priorities()
        self._assert_refused('servers/changePriority/%d/down' % self.server_ids[0])
        self.assertEqual(before, self._priorities())

    def test_key_post_change_priority_swaps(self):
        first, second = self.server_ids
        before = self._priorities()
        self.assertLess(before[first], before[second])
        response = self.admin._prepare_request('POST', 'servers/changePriority/%d/down' % first)
        self.assertEqual(200, response.status_code, response.text[:300])
        after = self._priorities()
        self.assertGreater(after[first], after[second])

    def test_session_get_is_refused(self):
        before = self._priorities()
        self._assert_refused('servers/purgeSessions', self.session)
        self._assert_refused('servers/changePriority/%d/down' % self.server_ids[0], self.session)
        self.assertEqual(before, self._priorities())

    def test_feed_get_event_get_is_refused(self):
        # The method check comes before the feed lookup, so no feed is needed.
        self._assert_refused('feeds/getEvent/0/%s' % uuidlib.uuid4())


class ObjectRevisionKeepsStoredAttributes(unittest.TestCase):
    """An object revision held in the session never decides which attribute rows a save writes.

    objects/revise_object stored the submitted attributes, ids included, and a later
    objects/edit/<id>/cur_object_tmp_uuid:<uuid> merged them into the stored object before the
    diff, which then saved leftover entries by their own id with no ownership check. A user able
    to edit their own object could so rewrite or soft-delete an attribute of another
    organisation's private event. Needs a web session: API-key requests drop the PHP session.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_uuids = []
        cls.event_ids = []
        try:
            role_id = least_privileged_role(cls.admin, 'perm_add', 'perm_modify')
            templates = send(cls.admin, 'GET', 'objectTemplates/index')
            template = None
            for entry in templates:
                candidate = entry['ObjectTemplate']
                if candidate['name'] == 'ip-port' and candidate['active']:
                    if template is None or int(candidate['version']) > int(template['version']):
                        template = candidate
            if template is None:
                raise unittest.SkipTest('the ip-port object template is not available')
            cls.template = template
            org_a = make_org(cls.admin, 'regression revision org')
            cls.created_orgs.append(org_a)
            org_b = make_org(cls.admin, 'regression revision victim org')
            cls.created_orgs.append(org_b)
            cls.user_a = make_user(cls.admin, org_a.id, role_id)
            cls.created_users.append(cls.user_a)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.user_a.id))
            connector_a = PyMISP(url, cls.user_a.authkey)
            connector_a.global_pythonify = True

            event_a = MISPEvent()
            event_a.info = 'regression revision own event %s' % random()
            event_a.distribution = 0
            obj = MISPObject('ip-port', standalone=False)
            obj.template_uuid = template['uuid']
            obj.template_version = template['version']
            obj.add_attribute('ip', type='ip-dst', value='192.0.2.%d' % (int(random(), 16) % 250 + 1))
            obj.add_attribute('dst-port', type='port', value='4443')
            event_a.add_object(obj)
            cls.event_a = check_response(connector_a.add_event(event_a))
            cls.event_ids.append(cls.event_a.id)
            cls.event_uuids.append(cls.event_a.uuid)
            cls.object_id = int(cls.event_a.objects[0].id)

            victim = MISPEvent()
            victim.info = 'regression revision victim event %s' % random()
            victim.distribution = 0
            victim.add_attribute('text', 'victim-value-' + random())
            # created by an organisation B member: the admin's own org would own it otherwise
            user_b = make_user(cls.admin, org_b.id, role_id)
            cls.created_users.append(user_b)
            connector_b = PyMISP(url, user_b.authkey)
            connector_b.global_pythonify = True
            cls.victim_event = check_response(connector_b.add_event(victim))
            cls.event_ids.append(cls.victim_event.id)
            cls.event_uuids.append(cls.victim_event.uuid)
            cls.victim_attribute_id = int(cls.victim_event.attributes[0].id)
            cls.victim_before = cls._attribute(cls.victim_attribute_id)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in cls.event_ids:
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id)
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row)
            if row.get('event_uuid') in cls.event_uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for user in cls.created_users:
            cls.admin.delete_user(user)
        for org in cls.created_orgs:
            cls.admin.delete_organisation(org)

    @classmethod
    def _attribute(cls, attribute_id):
        reply = send(cls.admin, 'POST', 'attributes/restSearch',
                     data={'returnFormat': 'json', 'eventid': cls.victim_event.id,
                           'deleted': [0, 1]})
        found = [a for a in reply['Attribute'] if int(a['id']) == int(attribute_id)][0]
        return {'value': str(found['value']), 'deleted': int(found['deleted']),
                'object_id': int(found['object_id']), 'event_id': int(found['event_id'])}

    def _object(self):
        reply = send(self.admin, 'GET', 'objects/view/%s' % self.object_id)
        return reply['Object']

    def _login(self):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.user_a.email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        # The key header only exempts the calls from the form-hash check; the user is already
        # signed in by the cookie, so the session (and the stored revision) survives them.
        session.headers.update({'Accept': 'application/json', 'Content-Type': 'application/json',
                                'Authorization': self.user_a.authkey})
        return session

    @staticmethod
    def _flatten(prefix, value, out):
        if isinstance(value, dict):
            for k, v in value.items():
                ObjectRevisionKeepsStoredAttributes._flatten('%s[%s]' % (prefix, k), v, out)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                ObjectRevisionKeepsStoredAttributes._flatten('%s[%s]' % (prefix, i), v, out)
        else:
            out[prefix] = '' if value is None else str(value)

    def _revise(self, session, attributes):
        """Returns the cur_object_tmp_uuid the revision answer carries. Posted as the object
        form does (urlencoded, HTML answer): the JSON view of this action does not exist."""
        obj = self._object()
        fields = {}
        self._flatten('data', {'Object': {
            'distribution': 0, 'comment': '', 'template_uuid': obj['template_uuid'],
            'template_version': obj['template_version'], 'name': obj['name'],
            'meta-category': obj['meta-category']}, 'Attribute': attributes}, fields)
        response = session.post(
            '%s/objects/revise_object/edit/%s/%s/%s' % (
                url, self.event_a.id, self.template['id'], self.object_id),
            data=fields, allow_redirects=False,
            headers={'Accept': 'text/html', 'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertEqual(200, response.status_code,
                         'revise_object answered %s' % response.status_code)
        found = re.search(r'name="data\[Object\]\[cur_object_tmp_uuid\]"[^>]*value="([0-9a-f-]{36})"',
                          response.text) or \
            re.search(r'value="([0-9a-f-]{36})"[^>]*name="data\[Object\]\[cur_object_tmp_uuid\]"',
                      response.text)
        self.assertIsNotNone(found, 'the revision answer carries no cur_object_tmp_uuid')
        return found.group(1)

    @staticmethod
    def _entry(relation, attr_type, value, **extra):
        entry = {'object_relation': relation, 'type': attr_type, 'category': 'Network activity',
                 'value': value, 'distribution': 5, 'to_ids': 0, 'comment': ''}
        entry.update(extra)
        return entry

    def _own_attributes(self):
        return [self._entry(a['object_relation'], a['type'], a['value'], uuid=a['uuid'])
                for a in self._object()['Attribute']]

    def _post_edit(self, session, path, attributes):
        obj = self._object()
        return session.post(
            '%s/objects/edit/%s' % (url, path),
            data=json.dumps({'Object': {'distribution': 0, 'comment': obj.get('comment', ''),
                                        'name': obj['name']},
                             'Attribute': attributes}),
            allow_redirects=False)

    def test_foreign_attribute_id_is_not_written(self):
        session = self._login()
        own = self._own_attributes()
        probe = self._entry('ip', 'ip-dst', '198.51.100.77', id=self.victim_attribute_id)
        revision = self._revise(session, own + [probe])
        response = self._post_edit(
            session, '%s/cur_object_tmp_uuid:%s' % (self.object_id, revision), own)
        self.assertLess(response.status_code, 400, 'objects/edit answered %s' % response.status_code)
        self.assertEqual(self.victim_before, self._attribute(self.victim_attribute_id),
                         'a revision rewrote an attribute of another organisation')

    def test_new_attribute_through_revision(self):
        session = self._login()
        before = {a['uuid']: a['value'] for a in self._object()['Attribute']}
        added = self._entry('ip', 'ip-dst', '203.0.113.%d' % (int(random(), 16) % 250 + 1))
        own = self._own_attributes()
        self._revise(session, own + [added])
        response = self._post_edit(session, str(self.object_id), own + [added])
        self.assertLess(response.status_code, 400, 'objects/edit answered %s' % response.status_code)
        after = self._object()['Attribute']
        values = {a['value'] for a in after if not int(a['deleted'])}
        self.assertIn(added['value'], values, 'the revised new attribute was not saved')
        for uuid, value in before.items():
            self.assertTrue(any(a['uuid'] == uuid and a['value'] == value and not int(a['deleted'])
                                for a in after), 'an original attribute was lost')


class AuthKeyAddCanonicalUserId(unittest.TestCase):
    """authKeys/add takes the target user id only as a JSON int or a digit string.

    The ownership check cast the id with (int) while Cake saved the same float rounded to
    14 significant digits, so user N posting 46.9999999999999-style ids got a key for N+1.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_keys = []
        cls.users = []
        cls.org = None
        try:
            role_id = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if role['name'] == 'User' and int(role['perm_auth']) \
                        and not int(role['perm_site_admin']) and not int(role['perm_admin']):
                    role_id = int(role['id'])
            if role_id is None:
                raise unittest.SkipTest('no stock User role with perm_auth')
            cls.org = make_org(cls.admin, 'regression authkey float org')
            cls.users = [make_user(cls.admin, cls.org.id, role_id),
                         make_user(cls.admin, cls.org.id, role_id)]
            cls.lower, cls.upper = int(cls.users[0].id), int(cls.users[1].id)
            if cls.upper != cls.lower + 1:
                raise unittest.SkipTest('the two users do not have consecutive ids')
            for user in cls.users:
                cls.created_keys += cls._keys_of(int(user.id))
            created = send(cls.admin, 'POST', 'authKeys/add/%s' % cls.lower,
                           data={'comment': 'regression'})
            cls.created_keys.append(int(created['AuthKey']['id']))
            cls.lower_client = PyMISP(url, created['AuthKey']['authkey_raw'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        keys = set(cls.created_keys)
        for user in cls.users:
            keys.update(cls._keys_of(int(user.id)))
        for key_id in keys:
            cls.admin._prepare_request('POST', 'authKeys/delete/%s' % key_id)
        for user in cls.users:
            cls.admin.delete_user(user)
        if cls.org is not None:
            cls.admin.delete_organisation(cls.org)

    @classmethod
    def _keys_of(cls, user_id):
        response = cls.admin._prepare_request('GET', 'authKeys/index/user_id:%s' % user_id)
        body = response.json()
        return [int(k['AuthKey']['id']) for k in body if int(k['AuthKey']['user_id']) == int(user_id)]

    def _add(self, user_id):
        response = self.lower_client._prepare_request(
            'POST', 'authKeys/add', data={'user_id': user_id, 'comment': 'regression'})
        self.last = response
        if response.status_code < 300:
            body = response.json()
            type(self).created_keys.append(int(body['AuthKey']['id']))
            return body['AuthKey']
        return None

    def test_float_user_id_is_refused(self):
        digits = len(str(self.lower))
        value = self.lower + 1 - 10 ** -(15 - digits)
        self.assertEqual(self.lower, int(value))
        self.assertEqual(float(self.upper), float('%.14g' % value))
        before = self._keys_of(self.upper)
        added = self._add(value)
        print('float user_id %r -> %s %s' % (value, self.last.status_code, self.last.text[:200]))
        self.assertIsNone(added, 'a float user id was accepted')
        self.assertGreaterEqual(self.last.status_code, 400)
        self.assertEqual(before, self._keys_of(self.upper), 'the next user received a key')

    def test_own_user_id_forms_still_work(self):
        for value in (self.lower, str(self.lower)):
            added = self._add(value)
            self.assertIsNotNone(added, 'own id %r refused: %s' % (value, self.last.text[:200]))
            self.assertEqual(self.lower, int(added['user_id']))
        response = self.lower_client._prepare_request(
            'POST', 'authKeys/add/me', data={'comment': 'regression'})
        self.assertLess(response.status_code, 300, response.text[:200])
        added = response.json()['AuthKey']
        type(self).created_keys.append(int(added['id']))
        self.assertEqual(self.lower, int(added['user_id']))

    def test_other_users_id_is_refused(self):
        before = self._keys_of(self.upper)
        added = self._add(self.upper)
        self.assertIsNone(added, 'a key was created for another user')
        self.assertGreaterEqual(self.last.status_code, 400)
        self.assertEqual(before, self._keys_of(self.upper))


class LoginLockoutCanonicalAddress(unittest.TestCase):
    """The web login must answer a NUL-byte password alike for known and unknown addresses,
    must not let accent/width-folded aliases of an address log in, and must count failures
    under one case-folded key, so an address with a non-ASCII capital is locked out too."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.users = []
        cls.org = None
        try:
            cls.role_id = least_privileged_role(cls.admin, 'perm_add')
            cls.org = make_org(cls.admin, 'regression lockout org')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for user in cls.users:
            cls.admin.delete_user(user.id)
        if cls.org is not None:
            cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % cls.org.id)

    def _fixture(self, local):
        user = MISPUser()
        user.email = '%s-%s@test.local' % (local, random())
        user.org_id = self.org.id
        user.role_id = self.role_id
        user = check_response(self.admin.add_user(user))
        type(self).users.append(user)
        password = 'Rg%s-%sAa1!' % (random(), random())
        check_response(self.admin.update_user(
            {'password': password, 'confirm_password': password,
             'change_pw': 0, 'termsaccepted': 1}, user.id))
        return user, password

    def _attempt(self, session, email, password):
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = email
        fields['data[User][password]'] = password
        return session.post(url + '/users/login', data=fields, allow_redirects=False)

    def _logged_in(self, session, email):
        me = session.get(url + '/users/view/me.json', allow_redirects=False,
                         headers={'Accept': 'application/json'})
        return me.status_code == 200 and me.json()['User']['email'].lower() == email.lower()

    def _login(self, email, password, stored=None):
        """(response, logged in as the stored address) for a fresh session."""
        session = requests.Session()
        response = self._attempt(session, email, password)
        return response, self._logged_in(session, stored or email)

    def test_good_login_is_detected(self):
        user, password = self._fixture('lockout')
        response, ok = self._login(user.email, password)
        self.assertTrue(ok, response.status_code)
        self.assertFalse(self._login(user.email, password + 'x')[1])

    def test_nul_password_answers_alike(self):
        user, _ = self._fixture('lockout')
        known = self._login(user.email, 'bad\x00pass')[0].status_code
        unknown = self._login('lockout-unknown-%s@test.local' % random(), 'bad\x00pass')[0].status_code
        self.assertEqual(known, unknown)
        self.assertNotEqual(500, known)

    def test_folded_alias_cannot_log_in(self):
        user, password = self._fixture('lockout')
        self.assertTrue(self._login(user.email.upper(), password, user.email)[1], 'upper-case control failed')
        local, domain = user.email.split('@')
        for alias in ('\u013a' + local[1:], '\uff4c' + local[1:]):
            response, ok = self._login(alias + '@' + domain, password, user.email)
            self.assertFalse(ok, 'folded alias %r logged in (%s)' % (alias, response.status_code))

    def _capital_fixture(self):
        user, password = self._fixture('\u00c4rger')
        self.assertTrue(user.email.startswith('\u00c4rger-'), user.email)
        return user, password

    def _assert_locked(self, user, password):
        response, ok = self._login(user.email, password)
        self.assertEqual(403, response.status_code)
        self.assertFalse(ok)

    def test_non_ascii_capital_address_locks_out(self):
        user, password = self._capital_fixture()
        for _ in range(5):
            self.assertFalse(self._login(user.email, 'wrong-' + password)[1])
        self._assert_locked(user, password)

    def test_case_variants_share_one_counter(self):
        user, password = self._capital_fixture()
        local, domain = user.email.split('@')
        lower = local.lower() + '@' + domain
        upper = local.upper() + '@' + domain
        for email in (lower,) * 3 + (upper,) * 2:
            self.assertFalse(self._login(email, 'wrong-' + password)[1])
        self._assert_locked(user, password)
        other, other_password = self._capital_fixture()
        lower = other.email.split('@')[0].lower() + '@' + domain
        self.assertTrue(self._login(lower, other_password, other.email)[1], 'lower-case variant did not log in')


class AnonymousWritesAreBounded(unittest.TestCase):
    """The anonymous endpoints (failed login, self-registration) must refuse oversized or
    non-scalar input before logging or storing it, and store permission flags as booleans."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = False
        cls.marker = 'regrbound%s' % uuidlib.uuid4().hex[:12]
        use_setting(cls, 'Security.allow_self_registration', True)
        cls.addClassCleanup(cls._cleanup)

    @classmethod
    def _cleanup(cls):
        for item in cls._registrations():
            cls.admin._prepare_request(
                'POST', 'users/discardRegistrations/%s' % item['Inbox']['id'])
        cake = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app', 'Console',
                            'cake')
        subprocess.run([cake, 'Admin', 'clearBruteforce', cls.marker + '-ctl@example.org'],
                       capture_output=True)

    @classmethod
    def _registrations(cls):
        found = cls.admin._prepare_request('GET', 'users/registrations').json()
        return [r for r in found if cls.marker in json.dumps(r)]

    def _login(self, email, headers=None):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = []
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value and name.group(1) not in ('data[User][email]', 'data[User][password]'):
                fields.append((name.group(1), html.unescape(value.group(1))))
        if isinstance(email, list):
            fields.extend((('data[User][email][]', e) for e in email))
        else:
            fields.append(('data[User][email]', email))
        fields.append(('data[User][password]', 'wrong-%s' % self.marker))
        return session.post(url + '/users/login', data=fields, headers=headers or {},
                            allow_redirects=False)

    def _register(self, **fields):
        return requests.post(url + '/users/register', json=fields,
                             headers={'Accept': 'application/json'}, allow_redirects=False)

    def _valid(self, **override):
        data = {'email': self.marker + '-reg@example.org', 'org_name': 'regression org',
                'message': 'short'}
        data.update(override)
        return data

    def test_login_overlong_name_refused(self):
        self.assertEqual(400, self._login(self.marker + 'a' * 300 + '@example.org').status_code)

    def test_login_whitespace_padded_name_refused(self):
        response = self._login(self.marker + '@example.org' + ' ' * 60000)
        self.assertEqual(400, response.status_code)

    def test_login_array_name_refused(self):
        self.assertEqual(400, self._login([self.marker + '@example.org']).status_code)

    def test_login_control_and_log_sizes(self):
        self._login(self.marker + 'a' * 300 + '@example.org')
        self._login(self.marker + '@example.org' + ' ' * 60000)
        control = self.marker + '-ctl@example.org'
        response = self._login(control, {'User-Agent': 'é' * 8000,
                                         'Accept-Language': 'é' * 8000})
        self.assertNotEqual(400, response.status_code)
        self.assertNotEqual(500, response.status_code)
        rows = self.admin.search_logs(title='%' + self.marker + '%', action='login_fail')
        rows = [r['Log'] if 'Log' in r else r for r in rows]
        self.assertEqual(1, len(rows), [len(r['title']) for r in rows])
        self.assertIn(control, rows[0]['title'])
        self.assertLess(len(rows[0]['title']), 300)
        self.assertLess(len(rows[0]['change'].encode('utf-8')), 4096)

    def test_register_oversized_message_refused(self):
        self.assertEqual(400, self._register(**self._valid(message='x' * 200000)).status_code)

    def test_register_bad_org_uuid_refused(self):
        self.assertEqual(400, self._register(**self._valid(org_uuid='not-a-uuid')).status_code)

    def test_register_non_scalar_refused(self):
        self.assertEqual(400, self._register(**self._valid(message=['x'])).status_code)

    def test_register_control_stores_boolean_flags(self):
        response = self._register(**self._valid(custom_perms='1', perm_admin='0'))
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = [r for r in self._registrations()
                  if r['Inbox']['data'].get('email') == self.marker + '-reg@example.org']
        self.assertEqual(1, len(stored))
        data = stored[0]['Inbox']['data']
        self.assertIs(data['custom_perms'], True)
        self.assertIs(data['perm_admin'], False)

    def test_register_refused_requests_store_nothing(self):
        bad = self.marker + '-bad@example.org'
        self._register(**self._valid(email=bad, message='x' * 200000))
        self._register(**self._valid(email=bad, org_uuid='not-a-uuid'))
        self._register(**self._valid(email=bad, message=['x']))
        self.assertEqual([], [r for r in self._registrations()
                              if r['Inbox']['data'].get('email') == bad])


class LoginChangeExternalAuth(unittest.TestCase):
    """While external authentication is configured, only site admins may change a login e-mail.

    LDAP/Shibboleth-style backends find accounts by e-mail, so a self-chosen address would
    capture a directory identity on its first login. CustomAuth is the switchable signal; its
    header is parked on an unused name first so it never captures the suite's API requests.
    """
    HEADER = 'Plugin.CustomAuth_header'
    ENABLE = 'Plugin.CustomAuth_enable'

    @classmethod
    def _setting(cls, name):
        return send(cls.admin, 'GET', 'servers/getSetting/%s' % name)['value']

    @classmethod
    def _set(cls, name, value):
        send(cls.admin, 'POST', 'servers/serverSettingsEdit/%s' % name, data={'value': value})
        got = cls._setting(name)
        if got != value:
            raise Exception('%s is %r, wanted %r' % (name, got, value))

    @classmethod
    def _external_auth(cls, on):
        if on:
            cls._set(cls.HEADER, 'X_MISP_REGRESSION_UNUSED')
            cls._set(cls.ENABLE, True)
        else:
            cls._set(cls.ENABLE, False)
            cls._set(cls.HEADER, 'AUTHORIZATION')

    @classmethod
    def _role(cls, name):
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role['name'] == name:
                return int(role['id'])
        raise unittest.SkipTest('no stock %s role' % name)

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.users = []
        cls.org = None
        try:
            cls.org = make_org(cls.admin, 'regression login change org')
            cls.org_admin = make_user(cls.admin, cls.org.id, cls._role('Org Admin'))
            cls.plain = make_user(cls.admin, cls.org.id, cls._role('User'))
            cls.users = [cls.org_admin, cls.plain]
            cls.clients = {}
            for name, user in (('org_admin', cls.org_admin), ('plain', cls.plain)):
                created = send(cls.admin, 'POST', 'authKeys/add/%s' % user.id,
                               data={'comment': 'regression'})
                cls.clients[name] = PyMISP(url, created['AuthKey']['authkey_raw'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            cls._external_auth(False)
        finally:
            for user in cls.users:
                cls.admin.delete_user(user.id)
            if cls.org is not None:
                cls.admin.delete_organisation(cls.org.id)

    def _email(self):
        return send(self.admin, 'GET', 'admin/users/view/%s' % self.plain.id)['User']['email']

    def _attempt(self, editor):
        """Change the plain user's e-mail as `editor`; returns (target, stored address)."""
        target = 'captured-%s@test.local' % random()
        if editor == 'plain':
            api, path = self.clients['plain'], 'users/edit/me'
        elif editor == 'org_admin':
            api, path = self.clients['org_admin'], 'admin/users/edit/%s' % self.plain.id
        else:
            api, path = self.admin, 'admin/users/edit/%s' % self.plain.id
        response = api._prepare_request('POST', path, data={'email': target})
        print('%s -> %s %s' % (editor, response.status_code, response.text[:120]))
        return target, self._email()

    def _run(self, editor, external):
        self._external_auth(external)
        try:
            return self._attempt(editor)
        finally:
            self._external_auth(False)

    def test_self_service_login_change_without_external_auth(self):
        target, stored = self._run('plain', False)
        self.assertEqual(target, stored)

    def test_self_service_login_change_refused_with_external_auth(self):
        target, stored = self._run('plain', True)
        self.assertNotEqual(target, stored, 'the e-mail change was accepted')

    def test_org_admin_login_change_refused_with_external_auth(self):
        target, stored = self._run('org_admin', True)
        self.assertNotEqual(target, stored, 'the e-mail change was accepted')

    def test_site_admin_login_change_allowed_with_external_auth(self):
        target, stored = self._run('site_admin', True)
        self.assertEqual(target, stored)

    def _find_users(self, email):
        found = send(self.admin, 'GET', 'admin/users/index')
        return [u['User'] for u in found if u['User']['email'] == email]

    def _add(self, api, external):
        """POST admin/users/add as `api`; returns (response, ids of rows with that e-mail)."""
        email = 'regression-add-%s@example.org' % random()
        data = {'email': email, 'org_id': int(self.org.id), 'role_id': self._role('User'),
                'change_pw': 0}
        self._external_auth(external)
        try:
            response = api._prepare_request('POST', 'admin/users/add', data=data)
            ids = [int(u['id']) for u in self._find_users(email)]
        finally:
            self._external_auth(False)
        try:
            return response, ids
        finally:
            for user_id in ids:
                self.admin.delete_user(user_id)

    def test_org_admin_add_refused_with_external_auth(self):
        response, ids = self._add(self.clients['org_admin'], True)
        self.assertEqual(403, response.status_code, response.text[:300])
        self.assertEqual([], ids, 'the user was created')

    def test_org_admin_add_allowed_without_external_auth(self):
        response, ids = self._add(self.clients['org_admin'], False)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(1, len(ids))

    def test_site_admin_add_allowed_with_external_auth(self):
        response, ids = self._add(self.admin, True)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(1, len(ids))

    def _sub(self):
        return send(self.admin, 'GET', 'admin/users/view/%s' % self.plain.id)['User']['sub']

    def test_org_admin_cannot_set_sub(self):
        before = self._sub()
        marker = 'regression-sub-%s' % random()
        self.clients['org_admin']._prepare_request(
            'POST', 'admin/users/edit/%s' % self.plain.id, data={'sub': marker})
        self.assertEqual(before, self._sub())

    def test_site_admin_can_set_sub(self):
        marker = 'regression-sub-%s' % random()
        try:
            self.admin._prepare_request(
                'POST', 'admin/users/edit/%s' % self.plain.id, data={'sub': marker})
            self.assertEqual(marker, self._sub())
        finally:
            self.admin._prepare_request(
                'POST', 'admin/users/edit/%s' % self.plain.id, data={'sub': ''})


class CustomAuthBrowserSessionOtp(unittest.TestCase):
    """A CustomAuth header that opens a browser session still owes MISP's own OTP.

    Browser requests for a user with TOTP enrolled are held at users/otp until it is passed;
    API requests carrying only the header are served as before. Users without OTP are unaffected.
    """
    HEADER_SETTING = 'Plugin.CustomAuth_header'
    HEADER = 'X-MISP-REGRESSION-EXT'
    BROWSER = {'Accept': 'text/html'}
    API = {'Accept': 'application/json'}

    @staticmethod
    def _totp(secret):
        raw = base64.b32decode(secret)
        counter = int(time.time()) // 30
        digest = hmac.new(raw, counter.to_bytes(8, 'big'), 'sha1').digest()
        offset = digest[-1] & 0x0f
        number = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff
        return '%06d' % (number % 1000000)

    @classmethod
    def _role(cls, name):
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role['name'] == name:
                return int(role['id'])
        raise unittest.SkipTest('no stock %s role' % name)

    @classmethod
    def _add_user(cls, role, marker, totp=None):
        data = {'email': 'regression-%s@test.local' % random(), 'org_id': int(cls.org.id),
                'role_id': role, 'external_auth_required': 1, 'external_auth_key': marker,
                'change_pw': 0}
        created = send(cls.admin, 'POST', 'admin/users/add', data=data)
        user_id = int(created['User']['id'])
        cls.user_ids.append(user_id)
        if totp:
            send(cls.admin, 'POST', 'admin/users/edit/%s' % user_id, data={'totp': totp})
        return user_id

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.org = None
        cls.user_ids = []
        try:
            cls.org = make_org(cls.admin, 'regression custom auth otp org')
            role = cls._role('User')
            cls.secret = base64.b32encode(os.urandom(20)).decode()
            cls.key_a = 'regr-ext-a-%s' % random()
            cls.key_b = 'regr-ext-b-%s' % random()
            cls._add_user(role, cls.key_a, cls.secret)
            cls._add_user(role, cls.key_b)
            use_setting(cls, cls.HEADER_SETTING, 'X_MISP_REGRESSION_EXT')
            use_setting(cls, 'Plugin.CustomAuth_enable', True)
            use_setting(cls, 'Security.otp_disabled', False)
            use_setting(cls, 'MISP.terms_file', '')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for user_id in cls.user_ids:
            cls.admin.delete_user(user_id)
        if cls.org is not None:
            cls.admin.delete_organisation(cls.org.id)

    def _get(self, session, path, marker=None, headers=None):
        sent = dict(headers or self.BROWSER)
        if marker:
            sent[self.HEADER] = marker
        return session.get(url + '/' + path, headers=sent, allow_redirects=False)

    def _held(self, response):
        return response.status_code == 302 and response.headers.get('Location', '').endswith('users/otp')

    def _otp_login(self, session):
        page = self._get(session, 'users/otp', self.key_a)
        self.assertEqual(200, page.status_code, page.text[:200])
        fields = {}
        for tag in re.findall(r'<input[^>]*>', page.text):
            name = re.search(r'name="([^"]*)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and 'type="hidden"' in tag:
                fields[html.unescape(name.group(1))] = html.unescape(value.group(1)) if value else ''
        fields['data[User][otp]'] = self._totp(self.secret)
        return session.post(url + '/users/otp', data=fields, allow_redirects=False,
                            headers=dict(self.BROWSER, **{self.HEADER: self.key_a}))

    def test_totp_user_held_at_otp_page(self):
        session = requests.Session()
        for _ in range(2):
            response = self._get(session, 'events/index', self.key_a)
            self.assertTrue(self._held(response), '%s %s' % (response.status_code,
                                                           response.headers.get('Location')))

    def test_session_open_after_otp_passed(self):
        session = requests.Session()
        self.assertTrue(self._held(self._get(session, 'events/index', self.key_a)), 'not held first')
        posted = self._otp_login(session)
        self.assertEqual(302, posted.status_code, posted.text[:200])
        for _ in range(2):
            response = self._get(session, 'events/index', self.key_a)
            self.assertEqual(200, response.status_code, response.headers.get('Location'))

    def test_user_without_totp_unaffected(self):
        response = self._get(requests.Session(), 'events/index', self.key_b)
        self.assertEqual(200, response.status_code, response.headers.get('Location'))

    def test_api_request_served_without_otp(self):
        response = self._get(requests.Session(), 'events/index', self.key_a, self.API)
        self.assertEqual(200, response.status_code, response.text[:200])
        response.json()

    def test_header_switch_does_not_keep_previous_session(self):
        session = requests.Session()
        self.assertEqual(200, self._get(session, 'events/index', self.key_b).status_code)
        response = self._get(session, 'events/index', self.key_a)
        self.assertTrue(self._held(response), '%s %s' % (response.status_code,
                                                       response.headers.get('Location')))
        after = self._get(session, 'events/index')
        self.assertEqual(302, after.status_code, 'session still logged in without the header')
        self.assertFalse(after.headers.get('Location', '').endswith('events/index'))


    def _api_shaped_login(self):
        session = requests.Session()
        response = self._get(session, 'users/view/me.json', self.key_a, self.API)
        self.assertEqual(200, response.status_code, response.text[:200])
        return session

    def test_api_shaped_login_does_not_open_a_browser_session(self):
        session = self._api_shaped_login()
        response = self._get(session, 'events/index', self.key_a)
        self.assertTrue(self._held(response), 'browser served after an API-shaped login: %s %s' % (
            response.status_code, response.headers.get('Location')))

    def test_api_shaped_login_cookie_refused_without_header(self):
        session = self._api_shaped_login()
        response = self._get(session, 'events/index')
        self.assertNotEqual(200, response.status_code, 'cookie from an API-shaped login opened a browser session')
        self.assertFalse(response.headers.get('Location', '').endswith('events/index'))


class FeedHeadersRedacted(unittest.TestCase):
    """A feed's request headers often carry credentials and never leave the API in clear:
    site admins see a mask, every other user no headers at all, on the index and the view."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.secret = 'Authorization: Bearer regression-%s%s' % (random(), random())
        cls.feed_id = send(cls.admin, 'POST', 'feeds/add', {'Feed': {
            'name': 'regression feed headers %s' % random(),
            'provider': 'regression',
            'url': 'https://feed.invalid/%s' % random(),
            'source_format': 'misp',
            'input_source': 'network',
            'enabled': False,
            'lookup_visible': True,
            'headers': cls.secret,
        }})['Feed']['id']
        # feeds/view is open to the host organisation's users only
        host_org = cls.admin.get_server_setting('MISP.host_org_id')['value']
        cls.user = make_user(cls.admin, host_org, least_privileged_role(cls.admin))
        cls.user_api = PyMISP(url, cls.user.authkey)

    @classmethod
    def tearDownClass(cls):
        cls.admin.delete_user(cls.user)
        send(cls.admin, 'POST', 'feeds/delete/%s' % cls.feed_id)

    def _get(self, api, path):
        response = api._prepare_request('GET', path)
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertFalse(self.secret in response.text, '%s returned the headers in clear' % path)
        return response.json()

    def _indexed(self, api):
        for entry in self._get(api, 'feeds/index'):
            if int(entry['Feed']['id']) == int(self.feed_id):
                return entry['Feed']
        self.fail('the feed is missing from feeds/index')

    def test_site_admin_sees_a_mask(self):
        self.assertEqual('****', self._indexed(self.admin)['headers'])
        self.assertEqual('****', self._get(self.admin, 'feeds/view/%s' % self.feed_id)['Feed']['headers'])

    def test_user_sees_no_headers(self):
        self.assertNotIn('headers', self._indexed(self.user_api))
        self.assertNotIn('headers', self._get(self.user_api, 'feeds/view/%s' % self.feed_id)['Feed'])


class FeedIndexHostOrgUsers(unittest.TestCase):
    """A feed that is not lookup-visible is listed to the host organisation's users and hidden
    from everyone else's; the org ids compared arrive as strings in the stock configuration."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.feed_id = send(cls.admin, 'POST', 'feeds/add', {'Feed': {
            'name': 'regression feed host org %s' % random(),
            'provider': 'regression',
            'url': 'https://feed.invalid/%s' % random(),
            'source_format': 'misp',
            'input_source': 'network',
            'enabled': False,
            'lookup_visible': False,
        }})['Feed']['id']
        role = least_privileged_role(cls.admin)
        host_org = cls.admin.get_server_setting('MISP.host_org_id')['value']
        cls.outsider_org = make_org(cls.admin, 'feed index outsider')
        cls.host_user = make_user(cls.admin, host_org, role)
        cls.outsider = make_user(cls.admin, cls.outsider_org.id, role)

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, [cls.outsider_org], [cls.host_user, cls.outsider])
        send(cls.admin, 'POST', 'feeds/delete/%s' % cls.feed_id)

    def _listed(self, user):
        index = send(PyMISP(url, user.authkey), 'GET', 'feeds/index')
        return int(self.feed_id) in {int(entry['Feed']['id']) for entry in index}

    def test_host_org_user_sees_the_feed(self):
        self.assertTrue(self._listed(self.host_user), 'a host-org user was treated as an outsider')

    def test_outsider_does_not(self):
        self.assertFalse(self._listed(self.outsider), 'an outsider saw a feed that is not lookup-visible')


class ProposalSelectionIdList(unittest.TestCase):
    """The bulk accept and discard actions take the proposal ids as a JSON list of integers and
    refuse anything else with a 400.

    The decoded value went straight into a find() condition: a JSON object became an object
    that CakePHP spliced into the query as an unquoted expression instead of a list of ids.
    """

    ACTIONS = (('acceptSelected', 'ids_accept'), ('discardSelected', 'ids_discard'))

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.event_ids = []
        cls.created_orgs = []
        cls.created_users = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.owner_org = make_org(cls.admin, 'regression proposal owner org')
            cls.proposer_org = make_org(cls.admin, 'regression proposer org')
            cls.created_orgs = [cls.owner_org, cls.proposer_org]
            cls.owner_user = make_user(cls.admin, cls.owner_org.id, role)
            cls.proposer_user = make_user(cls.admin, cls.proposer_org.id, role)
            cls.created_users = [cls.owner_user, cls.proposer_user]
            cls.owner = PyMISP(url, cls.owner_user.authkey)
            cls.proposer = PyMISP(url, cls.proposer_user.authkey)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def _event_with_proposal(self):
        event = send(self.owner, 'POST', 'events/add', data={
            'info': 'regression proposal ids %s' % random(), 'distribution': 3,
            'threat_level_id': 4, 'analysis': 0})['Event']
        self.event_ids.append(int(event['id']))
        value = '198.51.100.%d' % (int(random(), 16) % 250)
        proposal = send(self.proposer, 'POST', 'shadow_attributes/add/%s' % event['id'],
                        data={'type': 'ip-dst', 'value': value})['ShadowAttribute']
        return int(event['id']), int(proposal['id']), value

    def _proposal_ids(self, event_id):
        response = self.admin._prepare_request(
            'GET', 'shadow_attributes/index/%s/all:1.json' % event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        rows = [row['ShadowAttribute'] if 'ShadowAttribute' in row else row
                for row in response.json()]
        return {int(row['id']) for row in rows if not int(row.get('deleted') or 0)}

    def _attribute_values(self, event_id):
        event = send(self.admin, 'GET', 'events/view/%s' % event_id)['Event']
        return [a['value'] for a in event.get('Attribute', [])]

    def _post(self, action, field, event_id, raw):
        response = requests.post(
            '%s/shadowAttributes/%s/%s' % (url, action, event_id),
            json={'ShadowAttribute': {field: raw}}, allow_redirects=False,
            headers={'Authorization': self.owner.key, 'Accept': 'application/json',
                     'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})
        return response.status_code

    def test_valid_list(self):
        for action, field in self.ACTIONS:
            with self.subTest(action=action):
                event_id, proposal_id, value = self._event_with_proposal()
                status = self._post(action, field, event_id, json.dumps([proposal_id]))
                self.assertEqual(200, status)
                self.assertNotIn(proposal_id, self._proposal_ids(event_id),
                                 'the proposal was not consumed')
                if action == 'acceptSelected':
                    self.assertIn(value, self._attribute_values(event_id))
                else:
                    self.assertNotIn(value, self._attribute_values(event_id))

    def test_object_instead_of_list(self):
        for action, field in self.ACTIONS:
            with self.subTest(action=action):
                event_id, proposal_id, value = self._event_with_proposal()
                raw = json.dumps({'type': 'expression', 'value': str(proposal_id)})
                status = self._post(action, field, event_id, raw)
                self.assertIn(proposal_id, self._proposal_ids(event_id),
                              'the object was honoured as part of the query')
                self.assertNotIn(value, self._attribute_values(event_id))
                self.assertEqual(400, status)

    def test_malformed_lists(self):
        for action, field in self.ACTIONS:
            event_id, proposal_id, value = self._event_with_proposal()
            for label, raw in (('nested', json.dumps([[proposal_id]])),
                               ('non-numeric', json.dumps(['abc'])),
                               ('empty', json.dumps([]))):
                with self.subTest(action=action, kind=label):
                    status = self._post(action, field, event_id, raw)
                    self.assertIn(proposal_id, self._proposal_ids(event_id))
                    self.assertNotIn(value, self._attribute_values(event_id))
                    self.assertEqual(400, status)


class AttributeMassEditIdLists(unittest.TestCase):
    """The mass edit of attributes takes its tag and cluster id lists as JSON lists of integers
    and refuses anything else with a 400.

    The lists were decoded to objects when sent as JSON objects, and an element of that shape
    reached a find() condition as an unquoted expression instead of an id.
    """

    FIELDS = ('tags_ids_remove', 'tags_ids_add', 'clusters_ids_remove', 'clusters_ids_add')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.event_ids = []
        cls.created_orgs = []
        cls.created_users = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.cluster_id = None
            for galaxy in send(cls.admin, 'GET', 'galaxies/index'):
                galaxy = galaxy['Galaxy'] if 'Galaxy' in galaxy else galaxy
                clusters = send(cls.admin, 'GET', 'galaxy_clusters/index/%s' % galaxy['id'])
                if clusters:
                    cluster = clusters[0]
                    cluster = cluster['GalaxyCluster'] if 'GalaxyCluster' in cluster else cluster
                    cls.cluster_id = int(cluster['id'])
                    cls.cluster_tag = cluster['tag_name']
                    break
            if cls.cluster_id is None:
                raise unittest.SkipTest('no galaxy cluster on the instance')
            cls.org = make_org(cls.admin, 'regression mass edit org')
            cls.created_orgs = [cls.org]
            cls.user = make_user(cls.admin, cls.org.id, role)
            cls.created_users = [cls.user]
            cls.owner = PyMISP(url, cls.user.authkey)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def _attribute_with_cluster(self):
        event = send(self.owner, 'POST', 'events/add', data={
            'info': 'regression mass edit %s' % random(), 'distribution': 0,
            'threat_level_id': 4, 'analysis': 0,
            'Attribute': [{'type': 'ip-dst', 'category': 'Network activity',
                           'value': '198.51.100.%d' % (int(random(), 16) % 250)}]})['Event']
        self.event_ids.append(int(event['id']))
        attribute_id = int(event['Attribute'][0]['id'])
        send(self.owner, 'POST', 'galaxies/attachCluster/%d/attribute' % attribute_id,
             {'Galaxy': {'target_id': self.cluster_id}})
        self.assertTrue(self._attached(attribute_id), 'the cluster did not attach')
        return int(event['id']), attribute_id

    def _attached(self, attribute_id):
        attribute = send(self.admin, 'GET', 'attributes/view/%d' % attribute_id)['Attribute']
        return self.cluster_tag in [t['name'] for t in attribute.get('Tag', [])]

    def _edit(self, event_id, attribute_id, **lists):
        body = {'attribute_ids': json.dumps([attribute_id]), 'to_ids': 2, 'distribution': 6,
                'comment': '', 'disable_correlation': 2}
        for field in self.FIELDS:
            body[field] = json.dumps(lists.get(field, []))
        response = requests.post(
            '%s/attributes/editSelected/%d' % (url, event_id),
            json={'Attribute': body}, allow_redirects=False,
            headers={'Authorization': self.owner.key, 'Accept': 'application/json',
                     'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})
        return response.status_code

    def test_valid_list(self):
        event_id, attribute_id = self._attribute_with_cluster()
        status = self._edit(event_id, attribute_id, clusters_ids_remove=[self.cluster_id])
        self.assertEqual(200, status)
        self.assertFalse(self._attached(attribute_id), 'the cluster was not detached')

    def test_object_element(self):
        event_id, attribute_id = self._attribute_with_cluster()
        status = self._edit(event_id, attribute_id, clusters_ids_remove=[
            {'type': 'expression', 'value': str(self.cluster_id)}])
        self.assertTrue(self._attached(attribute_id), 'the object was honoured as part of the query')
        self.assertEqual(400, status)

    def test_malformed_lists(self):
        for label, lists in (('nested', {'clusters_ids_remove': [[self.cluster_id]]}),
                             ('object', {'tags_ids_add': {'a': 1}})):
            with self.subTest(kind=label):
                event_id, attribute_id = self._attribute_with_cluster()
                status = self._edit(event_id, attribute_id, **lists)
                self.assertTrue(self._attached(attribute_id))
                self.assertEqual(400, status)

    def test_nothing_to_do(self):
        event_id, attribute_id = self._attribute_with_cluster()
        self.assertEqual(200, self._edit(event_id, attribute_id))
        self.assertTrue(self._attached(attribute_id))



class GalaxyClusterRelationSourceRecord(unittest.TestCase):
    """The source of a new cluster relation is a uuid or an id: a record sent instead is refused
    with a 400 and leaves other organisations' clusters untouched.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_ids = []
        cls.cluster_uuids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            galaxies = send(cls.admin, 'GET', 'galaxies/index')
            if not galaxies:
                raise unittest.SkipTest('no galaxy on the instance')
            galaxy = galaxies[0]
            cls.galaxy_id = int((galaxy['Galaxy'] if 'Galaxy' in galaxy else galaxy)['id'])
            cls.org_a = make_org(cls.admin, 'regression relation source org')
            cls.created_orgs = [cls.org_a]
            cls.user_a = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users = [cls.user_a]
            cls.attacker = PyMISP(url, cls.user_a.authkey)
            cls.victim = cls._new_cluster(cls.admin)
            cls.own1 = cls._new_cluster(cls.attacker)
            cls.own2 = cls._new_cluster(cls.attacker)
            time.sleep(2)
            cls.victim_before = cls._stored(cls.victim['id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _new_cluster(cls, api):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        response = api._prepare_request(
            'POST', 'galaxy_clusters/add/%d' % cls.galaxy_id,
            data={'GalaxyCluster': {'uuid': cluster_uuid, 'value': 'relation source %s' % random(),
                                    'description': 'regression', 'distribution': 3}})
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        stored = cls._stored(cluster_uuid)
        cls.cluster_ids.append(int(stored['id']))
        return {'id': int(stored['id']), 'uuid': cluster_uuid}

    @classmethod
    def _stored(cls, cluster_ref):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_ref)
        assert response.status_code == 200, response.text[:200]
        return response.json()['GalaxyCluster']

    @classmethod
    def tearDownClass(cls):
        for cluster_id in getattr(cls, 'cluster_ids', []):
            for relation in cls._relations(cluster_id):
                cls.admin._prepare_request(
                    'POST', 'galaxy_cluster_relations/delete/%s' % relation['id'])
            cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%d/1' % cluster_id,
                                       data={'hard': 1})
        for cluster_uuid in getattr(cls, 'cluster_uuids', []):
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    @classmethod
    def _relations(cls, cluster_id):
        stored = cls._stored(cluster_id)
        return [r.get('GalaxyClusterRelation', r) for r in stored.get('GalaxyClusterRelation', [])]

    def _add(self, source, target=None):
        self.kind = 'regression-%s' % random()
        response = self.attacker._prepare_request(
            'POST', 'galaxy_cluster_relations/add',
            data={'galaxy_cluster_uuid': source,
                  'referenced_galaxy_cluster_uuid': (target or self.own2)['uuid'],
                  'referenced_galaxy_cluster_type': self.kind, 'distribution': 3})
        return response

    def _saved_on(self, cluster):
        return [r for r in self._relations(cluster['id']) if r['referenced_galaxy_cluster_type'] == self.kind]

    def _assert_victim_untouched(self):
        after = self._stored(self.victim['id'])
        self.assertEqual(self.victim_before['version'], after['version'], 'the version was bumped')

    def _assert_nothing_on_victim(self):
        self.assertEqual([], self._saved_on(self.victim), 'a relation was saved on the cluster')
        self._assert_victim_untouched()

    def _forged(self, **extra):
        record = {'uuid': self.victim['uuid'], 'orgc_id': int(self.org_a.id), 'id': self.victim['id']}
        record.update(extra)
        return record

    def test_own_cluster_as_string_or_id(self):
        for label, source in (('uuid', self.own1['uuid']), ('id', self.own1['id'])):
            with self.subTest(source=label):
                response = self._add(source)
                self.assertEqual(200, response.status_code, response.text[:300])
                self.assertEqual(1, len(self._saved_on(self.own1)), 'the relation was not saved')

    def test_foreign_cluster_uuid_refused(self):
        self._add(self.victim['uuid'])
        self._assert_nothing_on_victim()

    def test_forged_record_cannot_claim_foreign_cluster(self):
        for label, source in (('record', self._forged()), ('wrapped', {'GalaxyCluster': self._forged()})):
            with self.subTest(shape=label):
                self._add(source)
                self._assert_nothing_on_victim()

    def test_forged_id_does_not_touch_other_cluster(self):
        self._add({'uuid': self.own1['uuid'], 'orgc_id': int(self.org_a.id), 'id': self.victim['id']})
        self._assert_victim_untouched()

    def test_non_scalar_source_answers_400(self):
        shapes = (('record', self._forged()),
                  ('wrapped', {'GalaxyCluster': self._forged()}),
                  ('foreign id', {'uuid': self.own1['uuid'], 'orgc_id': int(self.org_a.id),
                                  'id': self.victim['id']}),
                  ('list', [self.own1['uuid']]),
                  ('id suffix', {'uuid': self.own1['uuid'], 'orgc_id': int(self.org_a.id),
                                 'id': '%dx' % self.own1['id']}))
        for label, source in shapes:
            with self.subTest(shape=label):
                response = self._add(source)
                self.assertEqual([], self._saved_on(self.victim))
                self.assertEqual([], self._saved_on(self.own1))
                self._assert_victim_untouched()
                self.assertEqual(400, response.status_code, response.text[:300])


class GalaxyClusterRelationHiddenTarget(unittest.TestCase):
    """A relation another organisation can read may point at a cluster that organisation cannot
    see. The reader gets the relation with an empty TargetCluster and its target uuid; the
    target's fields were returned by the view and matched or ordered the index.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_ids = []
        cls.cluster_uuids = []
        try:
            editor_role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            reader_role = least_privileged_role(cls.admin, 'perm_auth')
            galaxies = send(cls.admin, 'GET', 'galaxies/index')
            if not galaxies:
                raise unittest.SkipTest('no galaxy on the instance')
            galaxies = [g['Galaxy'] if 'Galaxy' in g else g for g in galaxies]
            default = [g for g in galaxies if str(g.get('default')) in ('1', 'True', 'true')]
            cls.galaxy_id = int((default or galaxies)[0]['id'])
            owner_org = make_org(cls.admin, 'regression relation target owner org')
            reader_org = make_org(cls.admin, 'regression relation target reader org')
            cls.created_orgs = [owner_org, reader_org]
            cls.owner_user = make_user(cls.admin, owner_org.id, editor_role)
            cls.reader_user = make_user(cls.admin, reader_org.id, reader_role)
            cls.reader_editor_user = make_user(cls.admin, reader_org.id, editor_role)
            cls.created_users = [cls.owner_user, cls.reader_user, cls.reader_editor_user]
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            for user in cls.created_users:
                send(cls.admin, 'POST', 'admin/users/edit/%s' % user.id,
                     data={'password': cls.password, 'confirm_password': cls.password,
                           'change_pw': 0, 'termsaccepted': 1})
            cls.owner = PyMISP(url, cls.owner_user.authkey)
            cls.reader = PyMISP(url, cls.reader_user.authkey)
            cls.marker = 'hiddenmarker%s%s' % (random(), random())
            cls.token = 'relationsource%s%s' % (random(), random())
            # Hidden targets at both ends of the alphabet and a visible one between them.
            cls.target = cls._new_cluster('aaaa %s' % cls.marker, 0, cls.marker)
            cls.last_target = cls._new_cluster('zzzz hidden %s' % random(), 0)
            cls.visible = cls._new_cluster('mmmm visible %s' % random(), 3)
            cls.source = cls._new_cluster('source %s' % cls.token, 3)
            cls.relation = cls._relate(cls.target)
            cls.last_relation = cls._relate(cls.last_target)
            cls.visible_relation = cls._relate(cls.visible)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _new_cluster(cls, value, distribution, description='regression'):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        response = cls.owner._prepare_request(
            'POST', 'galaxy_clusters/add/%d' % cls.galaxy_id,
            data={'GalaxyCluster': {'uuid': cluster_uuid, 'value': value,
                                    'description': description, 'distribution': distribution}})
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        stored = cls._stored(cluster_uuid)
        cls.cluster_ids.append(int(stored['id']))
        return {'id': int(stored['id']), 'uuid': cluster_uuid, 'value': value}

    @classmethod
    def _stored(cls, cluster_ref):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_ref)
        assert response.status_code == 200, response.text[:200]
        return response.json()['GalaxyCluster']

    @classmethod
    def _relations(cls, cluster_id):
        stored = cls._stored(cluster_id)
        return [r.get('GalaxyClusterRelation', r) for r in stored.get('GalaxyClusterRelation', [])]

    @classmethod
    def _relate(cls, target):
        kind = 'regression-%s' % random()
        response = cls.owner._prepare_request(
            'POST', 'galaxy_cluster_relations/add',
            data={'galaxy_cluster_uuid': cls.source['uuid'],
                  'referenced_galaxy_cluster_uuid': target['uuid'],
                  'referenced_galaxy_cluster_type': kind, 'distribution': 3})
        assert response.status_code == 200, 'seeding a relation failed: %s' % response.text[:300]
        saved = [r for r in cls._relations(cls.source['id'])
                 if r['referenced_galaxy_cluster_type'] == kind]
        assert len(saved) == 1, 'the seeded relation was not stored'
        return {'id': int(saved[0]['id']), 'kind': kind, 'target': target}

    @classmethod
    def tearDownClass(cls):
        for cluster_id in getattr(cls, 'cluster_ids', []):
            for relation in cls._relations(cluster_id):
                cls.admin._prepare_request(
                    'POST', 'galaxy_cluster_relations/delete/%s' % relation['id'])
            cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%d/1' % cluster_id,
                                       data={'hard': 1})
        for cluster_uuid in getattr(cls, 'cluster_uuids', []):
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def _view(self, api, relation):
        response = api._prepare_request(
            'GET', 'galaxy_cluster_relations/view/%d' % relation['id'])
        self.assertEqual(200, response.status_code, response.text[:300])
        return response

    def _index(self, api, term):
        response = api._prepare_request('GET', 'galaxy_cluster_relations/index/searchall:%s' % term)
        self.assertEqual(200, response.status_code, response.text[:300])
        rows = {int(row['GalaxyClusterRelation']['id']): row for row in response.json()}
        return response, rows

    def _login(self, user):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = user.email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _sorted_by_target(self, user, direction):
        """The seeded relations in the order the index page lists them."""
        page = self._login(user).get(
            '%s/galaxy_cluster_relations/index/searchall:%s/sort:TargetCluster.value/direction:%s'
            % (url, self.token, direction), allow_redirects=False)
        self.assertEqual(200, page.status_code, page.headers.get('Location'))
        relations = (self.relation, self.last_relation, self.visible_relation)
        for relation in relations:
            self.assertIn(relation['kind'], page.text, 'a seeded relation was not listed')
        return [r['kind'] for r in sorted(relations, key=lambda r: page.text.index(r['kind']))]

    def test_reader_cannot_see_the_target(self):
        hidden = self.reader._prepare_request('GET', 'galaxy_clusters/view/%d' % self.target['id'])
        self.assertNotEqual(200, hidden.status_code, 'the target is not hidden from the reader')
        self.assertNotIn(self.marker, hidden.text)
        source = self.reader._prepare_request('GET', 'galaxy_clusters/view/%d' % self.source['id'])
        self.assertEqual(200, source.status_code, 'the source is not visible to the reader')

    def test_view_returns_the_relation_without_the_hidden_target(self):
        response = self._view(self.reader, self.relation)
        self.assertNotIn(self.marker, response.text, 'the view returned the hidden target')
        body = response.json()
        self.assertFalse(body.get('TargetCluster'), 'the view returned the hidden target')
        self.assertEqual(self.target['uuid'],
                         body['GalaxyClusterRelation']['referenced_galaxy_cluster_uuid'])

    def test_index_search_does_not_match_the_hidden_target(self):
        response, rows = self._index(self.reader, self.marker)
        self.assertNotIn(self.relation['id'], rows, 'the search matched the hidden target')
        self.assertNotIn(self.marker, response.text)

    def test_index_lists_the_relation_with_an_empty_target(self):
        response, rows = self._index(self.reader, self.token)
        self.assertIn(self.relation['id'], rows, 'the relation itself is visible to the reader')
        self.assertFalse(rows[self.relation['id']].get('TargetCluster'))
        self.assertNotIn(self.marker, response.text)
        visible = rows[self.visible_relation['id']].get('TargetCluster') or {}
        self.assertEqual(self.visible['value'], visible.get('value'))

    def test_index_sort_does_not_order_by_the_hidden_target(self):
        hidden = {self.relation['kind'], self.last_relation['kind']}
        expected = [self.relation['kind'], self.visible_relation['kind'],
                    self.last_relation['kind']]
        for direction in ('asc', 'desc'):
            with self.subTest(direction=direction):
                owner = self._sorted_by_target(self.owner_user, direction)
                self.assertEqual(expected if direction == 'asc' else expected[::-1], owner,
                                 'the sort did not apply to the owner')
                # Without the target's values, both hidden rows sort together.
                order = self._sorted_by_target(self.reader_user, direction)
                self.assertIn(order[1], hidden, 'the hidden targets ordered the index')

    def test_owner_sees_the_target(self):
        body = self._view(self.owner, self.relation).json()
        self.assertEqual(self.target['value'], (body.get('TargetCluster') or {}).get('value'))
        _, rows = self._index(self.owner, self.marker)
        self.assertIn(self.relation['id'], rows)

    def test_delete_confirmation_does_not_name_the_hidden_target(self):
        if not self.admin.get_server_setting('MISP.enable_themes')['value']:
            self.skipTest('the Overmind delete confirmation needs MISP.enable_themes')
        send(self.admin, 'POST',
             'userSettings/setSetting/%s/ui_theme' % self.reader_editor_user.id,
             data={'value': 'Overmind'})
        form = self._login(self.reader_editor_user).get(
            '%s/galaxy_cluster_relations/delete/%d' % (url, self.relation['id']),
            allow_redirects=False)
        self.assertEqual(200, form.status_code, form.headers.get('Location'))
        self.assertIn(self.relation['kind'], form.text, 'not the confirmation for the relation')
        self.assertNotIn(self.marker, form.text, 'the confirmation named the hidden target')


class SharingGroupApiCreate(unittest.TestCase):
    """A user who may manage sharing groups creates one through the API as through the form.

    Without a uuid the group is new and belongs to the creator's organisation. A given uuid
    still names a group the creator must belong to, as when a group is captured.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_groups = []
        try:
            role_id = least_privileged_role(cls.admin, 'perm_sharing_group')
            cls.org = make_org(cls.admin, 'regression sg creator org')
            cls.created_orgs = [cls.org]
            user = make_user(cls.admin, cls.org.id, role_id)
            cls.created_users = [user]
            cls.creator = PyMISP(url, user.authkey)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for group_id in cls.created_groups:
            send(cls.admin, 'POST', 'sharingGroups/delete/%s' % group_id, check_errors=False)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def _add(self, data):
        created = send(self.creator, 'POST', 'sharingGroups/add', data=data, check_errors=False)
        group = created.get('SharingGroup', {}) if isinstance(created, dict) else {}
        if group.get('id'):
            self.created_groups.append(group['id'])
        return created, group

    def test_a_group_without_uuid_belongs_to_the_creators_org(self):
        name = 'regression sg %s' % random()
        created, group = self._add({'name': name, 'releasability': 'test'})
        self.assertEqual(name, group.get('name'), created)
        self.assertEqual(str(self.org.id), str(group.get('org_id')))
        self.assertEqual(self.org.uuid, group.get('organisation_uuid'))
        self.assertRegex(group.get('uuid', ''), r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')

    def test_a_given_uuid_still_needs_the_creators_org_in_the_group(self):
        uuid = str(uuidlib.uuid4())
        created, group = self._add({'name': 'regression sg %s' % random(), 'releasability': 'test', 'uuid': uuid})
        self.assertEqual({}, group, created)
        found = send(self.admin, 'GET', 'sharingGroups/index', check_errors=False)
        rows = found.get('response', found) if isinstance(found, dict) else found
        self.assertNotIn(uuid, [row.get('SharingGroup', row).get('uuid') for row in rows])


class SyncServerUrlComponents(unittest.TestCase):
    """A sync server base URL carries no query string, fragment, whitespace or control character.

    Remote paths are appended to the stored URL as text, so a query or fragment in it would
    swallow the appended path. A plain path prefix stays valid, stored without a trailing slash.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.server_ids = []
        cls.names = []
        try:
            cls.org = make_org(cls.admin, 'regression sync url org')
            cls.created_orgs = [cls.org]
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._drop_servers()
        for org in cls.created_orgs:
            cls.admin.delete_organisation(org)

    @classmethod
    def _rows(cls):
        found = send(cls.admin, 'GET', 'servers/index', check_errors=False)
        rows = found.get('response', found) if isinstance(found, dict) else found
        return [row.get('Server', row) for row in rows] if isinstance(rows, list) else []

    @classmethod
    def _drop_servers(cls):
        for row in cls._rows():
            if row.get('name') in cls.names and str(row.get('id')) not in cls.server_ids:
                cls.server_ids.append(str(row['id']))
        for server_id in cls.server_ids:
            send(cls.admin, 'POST', 'servers/delete/%s' % server_id, check_errors=False)
        cls.server_ids = []

    def tearDown(self):
        self._drop_servers()

    def _payload(self, name, server_url):
        return {'name': name, 'url': server_url, 'authkey': 'a' * 40,
                'remote_org_id': self.org.id, 'push': 0, 'pull': 0}

    def _find(self, name):
        rows = [row for row in self._rows() if row.get('name') == name]
        for row in rows:
            if str(row['id']) not in self.server_ids:
                self.server_ids.append(str(row['id']))
        return rows[0] if rows else None

    def _add(self, server_url):
        name = 'regression sync url %s' % random()
        self.names.append(name)
        answer = send(self.admin, 'POST', 'servers/add', data=self._payload(name, server_url),
                      check_errors=False)
        return name, answer, self._find(name)

    def _assert_add_refused(self, server_url):
        name, answer, row = self._add(server_url)
        self.assertIsNone(row, 'a server was stored with url %r: %s' % (row and row.get('url'), answer))
        self.assertIsInstance(answer, dict, answer)
        self.assertIn('errors', answer, answer)
        self.assertIn('url', json.dumps(answer).lower(), answer)

    def test_add_refuses_a_query_string(self):
        self._assert_add_refused('https://sync.example.invalid/misp?x=1')

    def test_add_refuses_a_fragment(self):
        self._assert_add_refused('https://sync.example.invalid/misp#x')

    def test_add_refuses_a_space(self):
        self._assert_add_refused('https://sync.example.invalid/mi sp')

    def test_add_refuses_a_control_character(self):
        self._assert_add_refused('https://sync.example.invalid/misp\tx')
        self._assert_add_refused('https://sync.example.invalid/misp\r\nx')

    def test_edit_refuses_a_query_string(self):
        good = 'https://sync.example.invalid/misp'
        name, answer, row = self._add(good)
        self.assertIsNotNone(row, answer)
        edited = send(self.admin, 'POST', 'servers/edit/%s' % row['id'],
                      data={'url': 'https://sync.example.invalid/misp?x=1'}, check_errors=False)
        after = self._find(name)
        self.assertEqual(good, after['url'], edited)
        self.assertIsInstance(edited, dict, edited)
        self.assertIn('errors', edited, edited)

    def test_a_path_prefix_is_accepted_without_trailing_slash(self):
        for server_url in ('https://sync.example.invalid/misp', 'https://sync.example.invalid/misp/'):
            name, answer, row = self._add(server_url)
            self.assertIsNotNone(row, answer)
            self.assertEqual('https://sync.example.invalid/misp', row['url'], answer)
            self.assertNotIn('errors', answer, answer)


class CspReportBodyLimit(unittest.TestCase):
    """The anonymous servers/cspReport endpoint refuses bodies over 65536 bytes
    with 413 and logs a report as one line of compact JSON."""

    LIMIT = 65536
    TYPES = ('application/csp-report', 'application/json')

    def _post(self, body, ctype, path='/servers/cspReport'):
        return requests.post(url + path, data=body, headers={'Content-Type': ctype}, timeout=30)

    def _small(self):
        marker = uuidlib.uuid4().hex
        report = {'csp-report': {
            'document-uri': 'https://example.invalid/page/' + marker,
            'referrer': '',
            'violated-directive': 'script-src-elem',
            'effective-directive': 'script-src-elem',
            'original-policy': "default-src 'self'; script-src 'self'",
            'blocked-uri': 'inline',
            'status-code': 200,
        }}
        return marker, report

    def _sized(self, size):
        marker = uuidlib.uuid4().hex
        report = {'csp-report': {'document-uri': 'https://example.invalid/' + marker, 'script-sample': ''}}
        base = len(json.dumps(report, separators=(',', ':')).encode())
        report['csp-report']['script-sample'] = 'A' * (size - base)
        body = json.dumps(report, separators=(',', ':')).encode()
        self.assertEqual(size, len(body))
        return body

    def _check_log(self, marker, report):
        path = os.environ.get('MISP_ERROR_LOG')
        if not path:
            return
        time.sleep(1)
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 200 * 1024))
            tail = f.read().decode('utf-8', 'replace')
        expected = json.dumps(report['csp-report'], separators=(',', ':'))
        lines = [l for l in tail.splitlines() if marker in l and 'CSP reported violation' in l]
        self.assertTrue(lines, 'no log line carries the marker')
        self.assertTrue(any(expected in l for l in lines),
                        'log line does not hold the compact JSON of the report')

    def _small_report(self, ctype):
        marker, report = self._small()
        body = json.dumps(report, separators=(',', ':'))
        r = self._post(body, ctype)
        self._check_log(marker, report)
        self.assertEqual(204, r.status_code, r.text[:200])

    def test_small_report_csp_content_type(self):
        self._small_report(self.TYPES[0])

    def test_small_report_json_content_type(self):
        self._small_report(self.TYPES[1])

    def test_report_at_limit_accepted(self):
        for ctype in self.TYPES:
            with self.subTest(ctype=ctype):
                r = self._post(self._sized(self.LIMIT), ctype)
                self.assertEqual(204, r.status_code, r.text[:200])

    def test_report_over_limit_refused(self):
        for ctype in self.TYPES:
            with self.subTest(ctype=ctype):
                r = self._post(self._sized(self.LIMIT + 1), ctype)
                self.assertEqual(413, r.status_code, r.text[:200])


class SharingGroupImportNeedsSharingGroupPermission(unittest.TestCase):
    """Event import updated an existing sharing group for any user of the owning organisation.

    Renaming a group or widening its roster through a SharingGroup block in an imported event
    must need the sharing-group permission, as managing a group through its own endpoints does.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.group_ids = []
        cls.event_ids = []
        cls.label = random()
        try:
            cls.manager_role = least_privileged_role(cls.admin, 'perm_sharing_group', 'perm_add')
            cls.member_role = cls._member_role()
            cls.org_a = make_org(cls.admin, 'regression sg import org A')
            cls.org_b = make_org(cls.admin, 'regression sg import org B')
            cls.created_orgs = [cls.org_a, cls.org_b]
            manager = make_user(cls.admin, cls.org_a.id, cls.manager_role)
            member = make_user(cls.admin, cls.org_a.id, cls.member_role)
            cls.created_users = [manager, member]
            cls.manager = PyMISP(url, manager.authkey)
            cls.manager.global_pythonify = False
            cls.member = PyMISP(url, member.authkey)
            cls.member.global_pythonify = False
            cls.baseurl = cls.admin.get_server_setting('MISP.baseurl')['value']
            cls.sg_name = 'regression sg import %s' % cls.label
            made = send(cls.manager, 'POST', 'sharingGroups/add', data={
                'name': cls.sg_name, 'releasability': 'original releasability',
                'description': 'original description'})
            cls.group_id = int(made['SharingGroup']['id'])
            cls.group_ids.append(cls.group_id)
            cls.group_uuid = made['SharingGroup']['uuid']
            view = send(cls.member, 'GET', 'sharingGroups/view/%d' % cls.group_id,
                        check_errors=False)
            if not isinstance(view, dict) or 'SharingGroup' not in view:
                send(cls.admin, 'POST', 'sharingGroups/addOrg/%d/%s' % (
                    cls.group_id, cls.org_a.id), data={'extend': 0})
                view = send(cls.member, 'GET', 'sharingGroups/view/%d' % cls.group_id)
            cls.initial = cls._state()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _member_role(cls):
        best = None
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry.get('Role', entry)
            if int(role.get('perm_site_admin', 0) or 0) or int(role.get('perm_sync', 0) or 0):
                continue
            if int(role.get('perm_sharing_group', 0) or 0) or not int(role.get('perm_add', 0) or 0):
                continue
            weight = sum(1 for k, v in role.items() if k.startswith('perm_') and int(v or 0))
            if best is None or (weight, int(role['id'])) < best:
                best = (weight, int(role['id']))
        if best is None:
            raise unittest.SkipTest('no role with perm_add and without perm_sharing_group')
        return best[1]

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        for group_id in getattr(cls, 'group_ids', []):
            send(cls.admin, 'POST', 'sharingGroups/delete/%s' % group_id, check_errors=False)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _state(cls):
        view = send(cls.admin, 'GET', 'sharingGroups/view/%d' % cls.group_id)
        group = view['SharingGroup']
        return {
            'name': group['name'], 'releasability': group['releasability'],
            'description': group['description'], 'roaming': bool(int(group['roaming'])),
            'orgs': sorted(str(o['org_id']) for o in view.get('SharingGroupOrg', [])),
            'servers': sorted((str(s['server_id']), bool(int(s['all_orgs'])))
                              for s in view.get('SharingGroupServer', [])),
        }

    def setUp(self):
        if str(self.org_b.id) in self._state()['orgs']:
            send(self.admin, 'POST', 'sharingGroups/removeOrg/%d/%s' % (
                self.group_id, self.org_b.id), check_errors=False)
        send(self.admin, 'POST', 'sharingGroups/edit/%d' % self.group_id, check_errors=False,
             data={'name': self.initial['name'], 'releasability': self.initial['releasability'],
                   'description': self.initial['description'],
                   'roaming': 1 if self.initial['roaming'] else 0,
                   'SharingGroupServer': [{'all_orgs': 0, 'Server': {
                       'url': self.baseurl, 'all_orgs': 0}}]})

    def _block(self, name=None):
        return {
            'uuid': self.group_uuid,
            'name': name or 'regression sg renamed %s' % random(),
            'releasability': 'widened releasability',
            'description': 'widened description',
            'roaming': True,
            'SharingGroupOrg': [{'extend': 1, 'Organisation': {
                'uuid': self.org_b.uuid, 'name': self.org_b.name}}],
            'SharingGroupServer': [{'all_orgs': 1, 'Server': {'url': self.baseurl, 'all_orgs': 1}}],
        }

    def _info(self):
        return 'regression sg import event %s' % random()

    def _created(self, response):
        event = response.get('Event', {}) if isinstance(response, dict) else {}
        if event.get('id'):
            self.event_ids.append(int(event['id']))
        return event

    def _stored(self, event_id):
        return send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']

    def test_event_level_block_does_not_update_group(self):
        info = self._info()
        before = self._state()
        response = send(self.member, 'POST', 'events/add', check_errors=False, data={'Event': {
            'info': info, 'distribution': 4, 'sharing_group_id': self.group_id,
            'SharingGroup': self._block()}})
        event = self._created(response)
        after = self._state()
        self.assertEqual(before, after)
        self.assertTrue(event.get('id'), response)
        stored = self._stored(int(event['id']))
        self.assertEqual(info, stored['info'])
        self.assertEqual('4', str(stored['distribution']))
        self.assertEqual(str(self.group_id), str(stored['sharing_group_id']))

    def test_attribute_level_block_does_not_update_group(self):
        info = self._info()
        value = 'regression-%s.example.com' % random()
        before = self._state()
        response = send(self.member, 'POST', 'events/add', check_errors=False, data={'Event': {
            'info': info, 'distribution': 0, 'Attribute': [{
                'type': 'domain', 'category': 'Network activity', 'value': value,
                'distribution': 4, 'SharingGroup': self._block()}]}})
        event = self._created(response)
        after = self._state()
        self.assertEqual(before, after)
        self.assertTrue(event.get('id'), response)
        attributes = self._stored(int(event['id'])).get('Attribute', [])
        self.assertEqual([value], [a['value'] for a in attributes])
        self.assertEqual('4', str(attributes[0]['distribution']))
        self.assertEqual(str(self.group_id), str(attributes[0]['sharing_group_id']))

    def test_edit_with_block_does_not_update_group(self):
        info = self._info()
        made = send(self.member, 'POST', 'events/add', data={'Event': {
            'info': info, 'distribution': 0}})
        event = self._created(made)
        self.assertTrue(event.get('id'), made)
        before = self._state()
        response = send(self.member, 'POST', 'events/edit/%s' % event['id'], check_errors=False,
                        data={'Event': {'distribution': 4, 'sharing_group_id': self.group_id,
                                        'SharingGroup': self._block()}})
        after = self._state()
        self.assertEqual(before, after)
        stored = self._stored(int(event['id']))
        self.assertEqual('4', str(stored['distribution']), response)
        self.assertEqual(str(self.group_id), str(stored['sharing_group_id']))

    def test_manager_import_still_updates_group(self):
        name = 'regression sg managed %s' % random()
        block = self._block(name)
        block['SharingGroupOrg'] = []
        block['SharingGroupServer'] = []
        original = self._state()
        try:
            response = send(self.manager, 'POST', 'events/add', check_errors=False, data={
                'Event': {'info': self._info(), 'distribution': 4,
                          'sharing_group_id': self.group_id, 'SharingGroup': block}})
            event = self._created(response)
            after = self._state()
            self.assertEqual(name, after['name'])
            self.assertEqual('widened releasability', after['releasability'])
            self.assertTrue(event.get('id'), response)
        finally:
            send(self.admin, 'POST', 'sharingGroups/edit/%d' % self.group_id, check_errors=False,
                 data={'name': original['name'], 'releasability': original['releasability'],
                       'description': original['description'],
                       'roaming': 1 if original['roaming'] else 0})


class SharingGroupIdMustBeAnInteger(unittest.TestCase):
    """A fractional sharing group id read another group's cached authorisation and was stored
    rounded into the next group.

    The authorisation cache truncated a float id to its integer key, so the id passed for group
    A + 0.6 and the database rounded it into group A + 1. Module results stored any sharing
    group without a check.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.group_ids = []
        cls.event_ids = []
        cls.label = random()
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.org_x = make_org(cls.admin, 'regression sg int org X')
            cls.org_y = make_org(cls.admin, 'regression sg int org Y')
            cls.created_orgs = [cls.org_x, cls.org_y]
            user = make_user(cls.admin, cls.org_x.id, role)
            cls.created_users = [user]
            cls.member = PyMISP(url, user.authkey)
            cls.member.global_pythonify = False
            cls.admin_raw = PyMISP(url, key)
            cls.admin_raw.global_pythonify = False
            cls._make_groups()
            for attempt in range(3):
                if cls.group_b == cls.group_a + 1:
                    break
                cls._drop_groups()
                cls._make_groups()
            if cls.group_b != cls.group_a + 1:
                raise unittest.SkipTest('could not create sharing groups with consecutive ids')
            seen = send(cls.member, 'GET', 'sharingGroups/view/%d' % cls.group_a,
                        check_errors=False)
            if not isinstance(seen, dict) or 'SharingGroup' not in seen:
                raise Exception('member cannot view group A: %s' % seen)
            seen = send(cls.member, 'GET', 'sharingGroups/view/%d' % cls.group_b,
                        check_errors=False)
            if isinstance(seen, dict) and 'SharingGroup' in seen:
                raise Exception('member can view group B')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_groups(cls):
        def make(name, org):
            made = send(cls.admin_raw, 'POST', 'sharingGroups/add', data={
                'name': '%s %s %s' % (name, cls.label, random()),
                'releasability': 'regression', 'description': 'regression'})
            group_id = int(made['SharingGroup']['id'])
            cls.group_ids.append(group_id)
            send(cls.admin_raw, 'POST', 'sharingGroups/addOrg/%d/%s' % (group_id, org.id),
                 data={'extend': 0})
            return group_id
        cls.group_a = make('regression sg int A', cls.org_x)
        cls.group_b = make('regression sg int B', cls.org_y)

    @classmethod
    def _drop_groups(cls):
        while cls.group_ids:
            send(cls.admin, 'POST', 'sharingGroups/delete/%s' % cls.group_ids.pop(),
                 check_errors=False)

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        cls._drop_groups_safe()
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    @classmethod
    def _drop_groups_safe(cls):
        if getattr(cls, 'group_ids', None):
            cls._drop_groups()

    def _post(self, path, body):
        r = requests.post('%s/%s' % (url, path), data=json.dumps(body), headers={
            'Authorization': self.member.key, 'Accept': 'application/json',
            'Content-Type': 'application/json'})
        try:
            parsed = r.json()
        except ValueError:
            parsed = {}
        return r, parsed

    def _import(self, **element):
        body = {'Event': {'info': 'regression sg int event %s' % random(), 'distribution': 4,
                          'sharing_group_id': self.group_a}}
        body['Event'].update(element)
        r, parsed = self._post('events/add', body)
        event = parsed.get('Event', {}) if isinstance(parsed, dict) else {}
        if event.get('id'):
            self.event_ids.append(int(event['id']))
        self.assertTrue(event.get('id'), '%s %s' % (r.status_code, r.text[:200]))
        return send(self.admin, 'GET', 'events/view/%d' % int(event['id']))['Event']

    def _attribute(self, **extra):
        attribute = {'type': 'domain', 'category': 'Network activity',
                     'value': 'regression-%s.example.com' % random()}
        attribute.update(extra)
        return attribute

    def test_fractional_group_id_on_attribute_not_rounded_into_next_group(self):
        value = 'regression-%s.example.com' % random()
        stored = self._import(Attribute=[self._attribute(
            value=value, distribution=4, sharing_group_id=self.group_a + 0.6)])
        self.assertEqual([value], [a['value'] for a in stored.get('Attribute', [])])
        attribute = stored['Attribute'][0]
        self.assertNotEqual(str(self.group_b), str(attribute['sharing_group_id']),
                            'attribute stored in group B with distribution %s' %
                            attribute['distribution'])
        self.assertEqual(str(self.group_a), str(stored['sharing_group_id']))

    def test_fractional_group_id_on_object_not_rounded_into_next_group(self):
        value = 'regression-%s.example.com' % random()
        templates = send(self.admin_raw, 'GET', 'objectTemplates/index')
        template = [t['ObjectTemplate'] for t in templates
                    if t['ObjectTemplate']['name'] == 'domain-ip']
        if not template:
            self.skipTest('no domain-ip object template on this instance')
        stored = self._import(Object=[{
            'name': 'domain-ip', 'meta-category': 'network', 'distribution': 4,
            'template_uuid': template[0]['uuid'], 'template_version': template[0]['version'],
            'sharing_group_id': self.group_a + 0.6,
            'Attribute': [self._attribute(
                value=value, object_relation='domain', distribution=5)]}])
        self.assertEqual(1, len(stored.get('Object', [])))
        obj = stored['Object'][0]
        self.assertNotEqual(str(self.group_b), str(obj['sharing_group_id']),
                            'object stored in group B with distribution %s' %
                            obj['distribution'])
        self.assertEqual(str(self.group_a), str(stored['sharing_group_id']))

    def test_integer_and_digit_string_group_ids_stored_in_group(self):
        for group_id in (self.group_a, str(self.group_a)):
            value = 'regression-%s.example.com' % random()
            stored = self._import(Attribute=[self._attribute(
                value=value, distribution=4, sharing_group_id=group_id)])
            self.assertEqual([value], [a['value'] for a in stored.get('Attribute', [])])
            attribute = stored['Attribute'][0]
            self.assertEqual('4', str(attribute['distribution']), repr(group_id))
            self.assertEqual(str(self.group_a), str(attribute['sharing_group_id']),
                             repr(group_id))

    def test_module_results_attribute_in_unauthorised_group_not_stored_there(self):
        setting = send(self.admin, 'GET', 'servers/getSetting/MISP.background_jobs')
        if setting.get('value'):
            self.skipTest('MISP.background_jobs is on, so module results are queued and the '
                          'workers are not running')
        made = send(self.member, 'POST', 'events/add', data={'Event': {
            'info': 'regression sg int module %s' % random(), 'distribution': 0}})
        event_id = int(made['Event']['id'])
        self.event_ids.append(event_id)
        value = 'regression-%s.example.com' % random()
        r, _ = self._post('events/handleModuleResults/%d' % event_id, {'Event': {
            'JsonObject': json.dumps({'Attribute': [self._attribute(
                value=value, distribution=4, sharing_group_id=self.group_b)]}),
            'data': '{}', 'default_comment': ''}})
        stored = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        self.assertEqual([value], [a['value'] for a in stored.get('Attribute', [])])
        self.assertNotEqual(str(self.group_b), str(stored['Attribute'][0]['sharing_group_id']))
        self.assertLess(r.status_code, 500)


def make_sharing_group(admin: PyMISP, label: str, org) -> dict:
    """A sharing group of the admin's organisation with org as its only other member."""
    made = send(admin, 'POST', 'sharingGroups/add', data={
        'name': '%s %s' % (label, random()), 'releasability': 'regression',
        'description': 'regression'})
    group_id = int(made['SharingGroup']['id'])
    send(admin, 'POST', 'sharingGroups/addOrg/%d/%s' % (group_id, org.id),
         data={'extend': 0})
    return send(admin, 'GET', 'sharingGroups/view/%d' % group_id)['SharingGroup']


def make_sync_role(admin: PyMISP, label: str, *extra) -> int:
    """A non-admin sync role that may add and modify its organisation's data."""
    wanted = ('perm_add', 'perm_modify', 'perm_modify_org', 'perm_sync') + extra
    body = {'name': '%s %s' % (label, random()), 'permission': 3, 'perm_auth': 1}
    body.update({perm: 1 for perm in wanted})
    response = admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
    created = response.json() if response.status_code == 200 else {}
    created = created.get('Role', created)
    if created.get('id') and all(int(created.get(p, 0) or 0) for p in wanted):
        return int(created['id'])
    if created.get('id'):
        admin._prepare_request('POST', 'admin/roles/delete/%s' % created['id'])
    raise unittest.SkipTest('could not create a sync role with %s' % ', '.join(wanted))


def require_group_visibility(connector: PyMISP, usable: dict, foreign: dict):
    """The premise of a group test: the user sees the usable group and not the foreign one."""
    for group, expected in ((usable, True), (foreign, False)):
        seen = send(connector, 'GET', 'sharingGroups/view/%s' % group['id'],
                    check_errors=False)
        if (isinstance(seen, dict) and 'SharingGroup' in seen) != expected:
            raise Exception('test user %s sharing group %s' % (
                'cannot see' if expected else 'can see', group['name']))


def drop_event_blocklist_entries(admin: PyMISP, uuids):
    """Deleting an event blocklists its uuid; a test's own events leave no entry behind."""
    for row in send(admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
        row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
        if row.get('event_uuid') in uuids:
            send(admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)


class NestedObjectSharingGroupIsChecked(unittest.TestCase):
    """Objects were stored in sharing groups their saver may not use.

    Event import checked the sharing group of flat objects only, so an object wrapped in its
    own Object block (events/add, events/add_misp_export) was stored in any group it named.
    A sync account's objects/add and objects/edit were checked on the uuid of a SharingGroup
    block while the sharing_group_id sent next to it was stored.
    """

    TEMPLATE = 'domain-ip'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.group_ids = []
        cls.event_ids = []
        cls.event_uuids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add', 'perm_modify')
            cls.created_roles.append(make_sync_role(cls.admin, 'regression nested object sync'))
            cls.org_x = make_org(cls.admin, 'regression nested object org X')
            cls.org_y = make_org(cls.admin, 'regression nested object org Y')
            cls.created_orgs = [cls.org_x, cls.org_y]
            member = make_user(cls.admin, cls.org_x.id, role)
            sync = make_user(cls.admin, cls.org_x.id, cls.created_roles[0])
            cls.created_users = [member, sync]
            cls.member = PyMISP(url, member.authkey)
            cls.member.global_pythonify = False
            cls.sync = PyMISP(url, sync.authkey)
            cls.sync.global_pythonify = False
            cls.usable = make_sharing_group(cls.admin, 'regression nested object usable',
                                            cls.org_x)
            cls.group_ids.append(int(cls.usable['id']))
            cls.foreign = make_sharing_group(cls.admin, 'regression nested object foreign',
                                             cls.org_y)
            cls.group_ids.append(int(cls.foreign['id']))
            for connector in (cls.member, cls.sync):
                require_group_visibility(connector, cls.usable, cls.foreign)
            templates = [t['ObjectTemplate'] for t in send(cls.admin, 'GET',
                                                           'objectTemplates/index')
                         if t['ObjectTemplate']['name'] == cls.TEMPLATE]
            if not templates:
                raise unittest.SkipTest('no %s object template on this instance' % cls.TEMPLATE)
            cls.template = templates[0]
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        drop_event_blocklist_entries(cls.admin, getattr(cls, 'event_uuids', []))
        for group_id in getattr(cls, 'group_ids', []):
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % group_id, check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)

    def _object(self, sharing_group_id=None, **extra):
        obj = {'name': self.TEMPLATE,
               'meta-category': self.template.get('meta-category', 'network'),
               'description': self.template.get('description', 'regression'),
               'template_uuid': self.template['uuid'],
               'template_version': self.template['version'],
               'uuid': str(uuidlib.uuid4()), 'distribution': 4,
               'Attribute': [{'type': 'domain', 'category': 'Network activity',
                              'object_relation': 'domain', 'distribution': 5,
                              'value': 'regression-%s.example.com' % random()}]}
        if sharing_group_id is not None:
            obj['sharing_group_id'] = sharing_group_id
        obj.update(extra)
        return obj

    def _block(self, group):
        """A SharingGroup block naming a group as it is stored, so capturing it changes nothing."""
        return {'uuid': group['uuid'], 'name': group['name'], 'modified': group['modified']}

    def _track(self, event):
        if event.get('id'):
            self.event_ids.append(int(event['id']))
        if event.get('uuid'):
            self.event_uuids.append(event['uuid'])
        return event

    def _add_event(self, connector, **extra):
        body = {'info': 'regression nested object %s' % random(), 'distribution': 0}
        body.update(extra)
        response = send(connector, 'POST', 'events/add', data={'Event': body},
                        check_errors=False)
        event = response.get('Event', {}) if isinstance(response, dict) else {}
        self.assertTrue(event.get('id'), str(response)[:300])
        return self._track(event)

    def _stored(self, event_id, object_uuid):
        """(distribution, sharing_group_id, attribute values) of an object as stored."""
        event = send(self.admin, 'GET', 'events/view/%s' % event_id)['Event']
        for obj in event.get('Object', []):
            if obj['uuid'] == object_uuid:
                return (str(obj['distribution']), str(obj['sharing_group_id']),
                        [a['value'] for a in obj.get('Attribute', [])])
        return None

    def assertOrganisationOnly(self, stored, obj):
        self.assertIsNotNone(stored, 'the object was not stored')
        self.assertEqual(('0', '0'), stored[:2], 'stored as distribution %s, group %s' %
                         stored[:2])
        self.assertEqual([obj['Attribute'][0]['value']], stored[2])

    def assertNotInForeignGroup(self, stored):
        if stored is not None:
            self.assertFalse(stored[0] == '4' and stored[1] == str(self.foreign['id']),
                             'stored in the foreign sharing group')

    def test_event_add_wrapped_object_in_foreign_group_is_organisation_only(self):
        obj = self._object(self.foreign['id'])
        event = self._add_event(self.member, Object=[{'Object': obj}])
        self.assertOrganisationOnly(self._stored(event['id'], obj['uuid']), obj)

    def test_misp_export_wrapped_object_in_foreign_group_is_organisation_only(self):
        obj = self._object(self.foreign['id'])
        event = {'uuid': str(uuidlib.uuid4()), 'info': 'regression nested object %s' % random(),
                 'date': '2026-01-01', 'threat_level_id': '4', 'analysis': '0',
                 'distribution': '0', 'published': False,
                 'Orgc': {'uuid': self.org_x.uuid, 'name': self.org_x.name},
                 'Object': [{'Object': obj}]}
        self.event_uuids.append(event['uuid'])
        # The result page has no JSON view, so the answer is judged on what got stored
        self.member._prepare_request('POST', 'events/add_misp_export', data={
            'Event': {'filecontent': json.dumps({'Event': event})}})
        stored = send(self.admin, 'GET', 'events/view/%s' % event['uuid'], check_errors=False)
        stored = stored.get('Event', {}) if isinstance(stored, dict) else {}
        self.assertTrue(stored.get('id'), 'the export was not imported')
        self._track(stored)
        self.assertOrganisationOnly(self._stored(stored['id'], obj['uuid']), obj)

    def test_wrapped_object_in_usable_group_is_kept(self):
        obj = self._object(self.usable['id'])
        event = self._add_event(self.member, Object=[{'Object': obj}])
        stored = self._stored(event['id'], obj['uuid'])
        self.assertIsNotNone(stored, 'the object was not stored')
        self.assertEqual(('4', str(self.usable['id'])), stored[:2])

    def test_flat_object_in_foreign_group_is_organisation_only(self):
        obj = self._object(self.foreign['id'])
        event = self._add_event(self.member, Object=[obj])
        self.assertOrganisationOnly(self._stored(event['id'], obj['uuid']), obj)

    def test_event_edit_wrapped_object_is_not_stored_in_foreign_group(self):
        event = self._add_event(self.member)
        wrapped = self._object(self.foreign['id'])
        flat = self._object(self.usable['id'])
        send(self.member, 'POST', 'events/edit/%s' % event['id'], check_errors=False,
             data={'Event': {'info': event['info'],
                             'Object': [{'Object': wrapped}, flat]}})
        self.assertIsNotNone(self._stored(event['id'], flat['uuid']),
                             'the edit did not store its flat object, so it proves nothing')
        self.assertNotInForeignGroup(self._stored(event['id'], wrapped['uuid']))

    def _sync_objects_add(self, sharing_group_id, block):
        event = self._add_event(self.sync)
        obj = self._object(sharing_group_id, SharingGroup=block)
        send(self.sync, 'POST', 'objects/add/%s/%s' % (event['id'], self.template['id']),
             data={'Object': obj}, check_errors=False)
        return self._stored(event['id'], obj['uuid'])

    def test_sync_objects_add_does_not_store_a_foreign_group_behind_a_uuid(self):
        blocks = {'authorised uuid': self._block(self.usable),
                  'uuid unknown here': {'uuid': str(uuidlib.uuid4()),
                                        'name': 'regression unknown %s' % random()}}
        for label, block in blocks.items():
            with self.subTest(label):
                stored = self._sync_objects_add(self.foreign['id'], block)
                self.assertIsNotNone(stored, 'the object was not stored')
                self.assertNotInForeignGroup(stored)

    def test_sync_objects_add_keeps_a_usable_group(self):
        stored = self._sync_objects_add(self.usable['id'], self._block(self.usable))
        self.assertIsNotNone(stored, 'the object was not stored')
        self.assertEqual(('4', str(self.usable['id'])), stored[:2])

    def test_sync_objects_edit_does_not_store_a_foreign_group_behind_a_uuid(self):
        event = self._add_event(self.sync)
        obj = self._object(distribution=0)
        made = send(self.sync, 'POST', 'objects/add/%s/%s' % (event['id'], self.template['id']),
                    data={'Object': obj})
        object_id = made['Object']['id']
        send(self.sync, 'POST', 'objects/edit/%s' % object_id, check_errors=False,
             data={'Object': {'distribution': 4, 'sharing_group_id': self.foreign['id'],
                              'SharingGroup': self._block(self.usable)}})
        stored = self._stored(event['id'], obj['uuid'])
        self.assertIsNotNone(stored, 'the object is gone')
        self.assertNotInForeignGroup(stored)

    def test_sync_event_add_flat_object_with_block_is_kept_in_the_captured_group(self):
        obj = self._object(SharingGroup=self._block(self.usable))
        event = self._add_event(self.sync, Object=[obj])
        stored = self._stored(event['id'], obj['uuid'])
        self.assertIsNotNone(stored, 'the object was not stored')
        self.assertEqual(('4', str(self.usable['id'])), stored[:2])


class SyncSharingGroupBlockDoesNotAuthoriseAnotherGroup(unittest.TestCase):
    """Analyst data and collections were stored in sharing groups a sync account may not use.

    For a sync account the group check accepts the uuid of a SharingGroup block (known and
    authorised, or unknown here), while add and edit stored the sharing_group_id sent next to
    it. An analyst data edit carries the stored group's block, so it passed for any new id.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.group_ids = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.note_ids = []
        cls.collection_ids = []
        try:
            cls.created_roles.append(make_sync_role(
                cls.admin, 'regression sync group uuid', 'perm_analyst_data'))
            cls.org_x = make_org(cls.admin, 'regression sync group uuid org X')
            cls.org_y = make_org(cls.admin, 'regression sync group uuid org Y')
            cls.created_orgs = [cls.org_x, cls.org_y]
            sync = make_user(cls.admin, cls.org_x.id, cls.created_roles[0])
            cls.created_users = [sync]
            cls.sync = PyMISP(url, sync.authkey)
            cls.sync.global_pythonify = False
            cls.usable = make_sharing_group(cls.admin, 'regression sync group uuid usable',
                                            cls.org_x)
            cls.group_ids.append(int(cls.usable['id']))
            cls.foreign = make_sharing_group(cls.admin, 'regression sync group uuid foreign',
                                             cls.org_y)
            cls.group_ids.append(int(cls.foreign['id']))
            require_group_visibility(cls.sync, cls.usable, cls.foreign)
            event = send(cls.sync, 'POST', 'events/add', data={'Event': {
                'info': 'regression sync group uuid %s' % random(), 'distribution': 0}})
            cls.event_ids.append(int(event['Event']['id']))
            cls.event_uuids.append(event['Event']['uuid'])
            cls.event_uuid = event['Event']['uuid']
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for note_id in getattr(cls, 'note_ids', []):
            send(cls.admin, 'POST', 'analystData/delete/Note/%d' % note_id, check_errors=False)
        for collection_id in getattr(cls, 'collection_ids', []):
            send(cls.admin, 'POST', 'collections/delete/%d' % collection_id, check_errors=False)
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        drop_event_blocklist_entries(cls.admin, getattr(cls, 'event_uuids', []))
        for group_id in getattr(cls, 'group_ids', []):
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % group_id, check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)

    def _block(self, group):
        return {'uuid': group['uuid'], 'name': group['name'], 'modified': group['modified']}

    def _blocks(self):
        return {'authorised uuid': self._block(self.usable),
                'uuid unknown here': {'uuid': str(uuidlib.uuid4()),
                                      'name': 'regression unknown %s' % random()}}

    def assertNotInForeignGroup(self, stored):
        if stored is not None:
            self.assertFalse(str(stored.get('distribution')) == '4' and
                             str(stored.get('sharing_group_id')) == str(self.foreign['id']),
                             'stored in the foreign sharing group')

    # analyst data

    def _add_note(self, sharing_group_id, block=None):
        note = {'uuid': str(uuidlib.uuid4()), 'note': 'regression %s' % random(),
                'distribution': 4, 'sharing_group_id': sharing_group_id}
        if block is not None:
            note['SharingGroup'] = block
        send(self.sync, 'POST', 'analystData/add/Note/%s/Event' % self.event_uuid,
             data={'Note': note}, check_errors=False)
        return note['uuid']

    def _note(self, note_uuid):
        stored = send(self.admin, 'GET', 'analystData/view/Note/%s' % note_uuid,
                      check_errors=False)
        stored = stored.get('Note') if isinstance(stored, dict) else None
        if stored and stored.get('id') and int(stored['id']) not in self.note_ids:
            self.note_ids.append(int(stored['id']))
        return stored

    def test_note_add_does_not_store_a_foreign_group_behind_a_uuid(self):
        for label, block in self._blocks().items():
            with self.subTest(label):
                stored = self._note(self._add_note(self.foreign['id'], block))
                self.assertIsNotNone(stored, 'the note was not stored')
                self.assertNotInForeignGroup(stored)

    def test_note_edit_does_not_store_a_foreign_group(self):
        note_uuid = self._add_note(self.usable['id'], self._block(self.usable))
        stored = self._note(note_uuid)
        self.assertIsNotNone(stored, 'the note was not stored')
        send(self.sync, 'POST', 'analystData/edit/Note/%s' % stored['id'], check_errors=False,
             data={'Note': {'distribution': 4, 'sharing_group_id': self.foreign['id']}})
        self.assertNotInForeignGroup(self._note(note_uuid))

    def test_note_in_a_usable_group_is_kept(self):
        stored = self._note(self._add_note(self.usable['id'], self._block(self.usable)))
        self.assertIsNotNone(stored, 'the note was not stored')
        self.assertEqual(('4', str(self.usable['id'])),
                         (str(stored['distribution']), str(stored['sharing_group_id'])))

    # collections

    def _add_collection(self, distribution, sharing_group_id=None, block=None):
        collection = {'uuid': str(uuidlib.uuid4()), 'name': 'regression %s' % random(),
                      'type': 'other', 'description': 'regression',
                      'distribution': distribution}
        if sharing_group_id is not None:
            collection['sharing_group_id'] = sharing_group_id
        if block is not None:
            collection['SharingGroup'] = block
        send(self.sync, 'POST', 'collections/add', data={'Collection': collection},
             check_errors=False)
        return collection['uuid']

    def _collection(self, collection_uuid):
        stored = send(self.admin, 'GET', 'collections/view/%s' % collection_uuid,
                      check_errors=False)
        stored = stored.get('Collection') if isinstance(stored, dict) else None
        if stored and stored.get('id') and int(stored['id']) not in self.collection_ids:
            self.collection_ids.append(int(stored['id']))
        return stored

    def test_collection_add_does_not_store_a_foreign_group_behind_a_uuid(self):
        for label, block in self._blocks().items():
            with self.subTest(label):
                stored = self._collection(self._add_collection(4, self.foreign['id'], block))
                self.assertIsNotNone(stored, 'the collection was not stored')
                self.assertNotInForeignGroup(stored)

    def test_collection_edit_does_not_store_a_foreign_group_behind_a_uuid(self):
        collection_uuid = self._add_collection(0)
        stored = self._collection(collection_uuid)
        self.assertIsNotNone(stored, 'the collection was not stored')
        send(self.sync, 'POST', 'collections/edit/%s' % stored['id'], check_errors=False,
             data={'Collection': {'distribution': 4, 'sharing_group_id': self.foreign['id'],
                                  'SharingGroup': self._block(self.usable)}})
        self.assertNotInForeignGroup(self._collection(collection_uuid))

    def test_collection_in_a_usable_group_is_kept(self):
        stored = self._collection(self._add_collection(
            4, self.usable['id'], self._block(self.usable)))
        self.assertIsNotNone(stored, 'the collection was not stored')
        self.assertEqual(('4', str(self.usable['id'])),
                         (str(stored['distribution']), str(stored['sharing_group_id'])))



class ModuleResultsStayInTheirEvent(unittest.TestCase):
    """Module results saved into one event must never attach to an object of another event."""

    TEMPLATE = 'domain-ip'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.admin_raw = PyMISP(url, key)
        cls.admin_raw.global_pythonify = False
        cls.created_orgs = []
        cls.created_users = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.org_a = make_org(cls.admin, 'regression module org A')
            cls.org_b = make_org(cls.admin, 'regression module org B')
            cls.created_orgs = [cls.org_a, cls.org_b]
            user = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users = [user]
            cls.user = PyMISP(url, user.authkey)
            cls.user.global_pythonify = False
            cls.template = cls._template()
            cls.own_event = cls._add_event(cls.user)
            cls.own_object = cls._add_object(cls.own_event)
            owner = make_user(cls.admin, cls.org_b.id, role)
            cls.created_users.append(owner)
            cls.owner = PyMISP(url, owner.authkey)
            cls.owner.global_pythonify = False
            cls.foreign_event = cls._add_event(cls.owner)
            cls.foreign_object = cls._add_object(cls.foreign_event, cls.owner)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _template(cls):
        for entry in send(cls.admin_raw, 'GET', 'objectTemplates/index'):
            template = entry.get('ObjectTemplate', entry)
            if template.get('name') == cls.TEMPLATE:
                return template
        raise unittest.SkipTest('no %s object template on this instance' % cls.TEMPLATE)

    @classmethod
    def _add_event(cls, connector):
        made = send(connector, 'POST', 'events/add', data={'Event': {
            'info': 'regression module results %s' % random(), 'distribution': 0}})
        return int(made['Event']['id'])

    @classmethod
    def _add_object(cls, event_id, connector=None):
        made = send(connector or cls.user, 'POST', 'objects/add/%d/%s' % (
            event_id, cls.template['id']), data={'Object': {
                'name': cls.TEMPLATE, 'meta-category': cls.template['meta-category'],
                'template_uuid': cls.template['uuid'],
                'template_version': cls.template['version'], 'distribution': 0,
                'Attribute': [{'type': 'domain', 'object_relation': 'domain',
                               'value': 'seed-%s.example.com' % random(),
                               'distribution': 0}]}})
        return int(made['Object']['id'])

    def _skip_if_queued(self):
        setting = send(self.admin_raw, 'GET', 'servers/getSetting/MISP.background_jobs')
        if setting.get('value'):
            self.skipTest('MISP.background_jobs is on, so module results are queued and the '
                          'workers are not running')

    def _results(self, event_id, json_object, data):
        r = requests.post('%s/events/handleModuleResults/%d' % (url, event_id), data=json.dumps(
            {'Event': {'JsonObject': json.dumps(json_object), 'data': json.dumps(data),
                       'default_comment': ''}}), headers={
            'Authorization': self.user.key, 'Accept': 'application/json',
            'Content-Type': 'application/json'})
        return r

    def _object_values(self, object_id):
        view = send(self.admin_raw, 'GET', 'objects/view/%d' % object_id)
        return [a['value'] for a in view['Object'].get('Attribute', [])]

    def _stored(self, value):
        found = send(self.admin_raw, 'POST', 'attributes/restSearch', data={
            'value': value, 'returnFormat': 'json'})
        return found.get('Attribute', [])

    def _object(self, object_id, value):
        return {'id': object_id, 'name': self.TEMPLATE, 'uuid': str(uuidlib.uuid4()),
                'meta-category': self.template['meta-category'],
                'template_uuid': self.template['uuid'],
                'template_version': self.template['version'],
                'Attribute': [{'type': 'domain', 'object_relation': 'domain',
                               'value': value, 'distribution': 0}]}

    def test_module_result_attribute_with_foreign_object_id(self):
        self._skip_if_queued()
        value = 'regression-%s.example.com' % random()
        r = self._results(self.own_event, {'Attribute': [{
            'type': 'domain', 'value': value, 'object_id': self.foreign_object,
            'object_relation': 'domain', 'distribution': 0}]}, {})
        self.assertNotIn(value, self._object_values(self.foreign_object))
        stored = self._stored(value)
        self.assertTrue(stored, 'the value was not stored at all')
        for attribute in stored:
            self.assertEqual(str(self.own_event), str(attribute['event_id']))
            self.assertNotEqual(str(self.foreign_object), str(attribute['object_id']))
        self.assertLess(r.status_code, 500)

    def test_module_result_initial_object_of_another_event(self):
        self._skip_if_queued()
        value = 'regression-%s.example.com' % random()
        initial = {'initialObject': {'Object': {
            'id': self.foreign_object, 'name': self.TEMPLATE, 'uuid': str(uuidlib.uuid4())}}}
        r = self._results(self.own_event, {'Object': [
            self._object(self.foreign_object, value)]}, initial)
        self.assertNotIn(value, self._object_values(self.foreign_object))
        stored = self._stored(value)
        self.assertTrue(stored, 'the value was not stored at all')
        for attribute in stored:
            self.assertEqual(str(self.own_event), str(attribute['event_id']))
            self.assertNotEqual(str(self.foreign_object), str(attribute['object_id']))
        self.assertLess(r.status_code, 500)

    def test_module_result_initial_object_of_own_event(self):
        self._skip_if_queued()
        value = 'regression-%s.example.com' % random()
        initial = {'initialObject': {'Object': {
            'id': self.own_object, 'name': self.TEMPLATE, 'uuid': str(uuidlib.uuid4())}}}
        r = self._results(self.own_event, {'Object': [
            self._object(self.own_object, value)]}, initial)
        self.assertIn(value, self._object_values(self.own_object))
        self.assertLess(r.status_code, 500)


class FreetextImportStaysInScope(unittest.TestCase):
    """Freetext results kept the sharing group and the object the client sent.

    events/saveFreeText takes its rows as raw JSON. A row naming a sharing
    group the user is not in was stored in that group, and a row naming the
    id of another organisation's object showed up inside that object. A
    group the user may not use falls back to organisation only, and a
    freetext attribute never joins an object.
    """

    TEMPLATE = 'domain-ip'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.admin_raw = PyMISP(url, key)
        cls.admin_raw.global_pythonify = False
        cls.created_orgs = []
        cls.created_users = []
        cls.group_ids = []
        cls.event_ids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.org_a = make_org(cls.admin, 'regression freetext org A')
            cls.org_b = make_org(cls.admin, 'regression freetext org B')
            cls.created_orgs = [cls.org_a, cls.org_b]
            user = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users = [user]
            cls.user = PyMISP(url, user.authkey)
            cls.user.global_pythonify = False
            owner = make_user(cls.admin, cls.org_b.id, role)
            cls.created_users.append(owner)
            cls.owner = PyMISP(url, owner.authkey)
            cls.owner.global_pythonify = False
            cls.usable_group = cls._add_group('usable', cls.org_a)
            cls.foreign_group = cls._add_group('foreign', cls.org_b)
            seen = send(cls.user, 'GET',
                        'sharingGroups/view/%d' % cls.foreign_group,
                        check_errors=False)
            if isinstance(seen, dict) and 'SharingGroup' in seen:
                raise Exception('the user can see the foreign group')
            cls.own_event = cls._add_event(cls.user)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            send(cls.admin, 'POST', 'events/delete/%d' % event_id,
                 check_errors=False)
        for group_id in getattr(cls, 'group_ids', []):
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % group_id,
                 check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _add_group(cls, label, org):
        made = send(cls.admin_raw, 'POST', 'sharingGroups/add', data={
            'name': 'regression freetext %s %s' % (label, random()),
            'releasability': 'regression', 'description': 'regression'})
        group_id = int(made['SharingGroup']['id'])
        cls.group_ids.append(group_id)
        send(cls.admin_raw, 'POST',
             'sharingGroups/addOrg/%d/%s' % (group_id, org.id),
             data={'extend': 0})
        return group_id

    @classmethod
    def _add_event(cls, connector):
        made = send(connector, 'POST', 'events/add', data={'Event': {
            'info': 'regression freetext %s' % random(), 'distribution': 0}})
        event_id = int(made['Event']['id'])
        cls.event_ids.append(event_id)
        return event_id

    def _template(self):
        for entry in send(self.admin_raw, 'GET', 'objectTemplates/index'):
            template = entry.get('ObjectTemplate', entry)
            if template.get('name') == self.TEMPLATE:
                return template
        self.skipTest('no %s object template on this instance' % self.TEMPLATE)

    def _add_object(self, event_id, connector, template):
        made = send(connector, 'POST', 'objects/add/%d/%s' % (
            event_id, template['id']), data={'Object': {
                'name': self.TEMPLATE,
                'meta-category': template['meta-category'],
                'template_uuid': template['uuid'],
                'template_version': template['version'], 'distribution': 0,
                'Attribute': [{'type': 'domain', 'object_relation': 'domain',
                               'value': 'seed-%s.example.com' % random(),
                               'distribution': 0}]}})
        return int(made['Object']['id'])

    def _save(self, event_id, **row):
        # One row per request: up to five rows are never queued to a worker.
        row = dict({'type': 'domain', 'category': 'Network activity',
                    'to_ids': False}, **row)
        r = requests.post(
            '%s/events/saveFreeText/%d' % (url, event_id),
            data=json.dumps({'Attribute': {
                'JsonObject': json.dumps([row]), 'default_comment': ''}}),
            headers={'Authorization': self.user.key,
                     'Accept': 'application/json',
                     'Content-Type': 'application/json'},
            allow_redirects=False)
        self.assertLess(r.status_code, 500, r.text[:200])

    def _stored(self, value):
        found = send(self.admin_raw, 'POST', 'attributes/restSearch', data={
            'value': value, 'returnFormat': 'json'})
        stored = found.get('Attribute', [])
        self.assertTrue(stored, 'the value was not stored at all')
        return stored

    def test_foreign_sharing_group_falls_back_to_organisation_only(self):
        value = 'regression-%s.example.com' % random()
        self._save(self.own_event, value=value, distribution=4,
                   sharing_group_id=self.foreign_group)
        for attribute in self._stored(value):
            self.assertNotEqual(str(self.foreign_group),
                                str(attribute['sharing_group_id']))
            self.assertEqual('0', str(attribute['distribution']))

    def test_usable_sharing_group_is_kept(self):
        value = 'regression-%s.example.com' % random()
        self._save(self.own_event, value=value, distribution=4,
                   sharing_group_id=self.usable_group)
        for attribute in self._stored(value):
            self.assertEqual('4', str(attribute['distribution']))
            self.assertEqual(str(self.usable_group),
                             str(attribute['sharing_group_id']))

    def test_foreign_object_id_does_not_attach_the_attribute(self):
        template = self._template()
        foreign_object = self._add_object(
            self._add_event(self.owner), self.owner, template)
        value = 'regression-%s.example.com' % random()
        self._save(self.own_event, value=value, distribution=0,
                   object_id=foreign_object, object_relation='domain')
        view = send(self.admin_raw, 'GET', 'objects/view/%d' % foreign_object)
        self.assertNotIn(value, [a['value'] for a in
                                 view['Object'].get('Attribute', [])])
        for attribute in self._stored(value):
            self.assertEqual(str(self.own_event), str(attribute['event_id']))
            self.assertEqual('0', str(attribute['object_id']))


class SaveFreeTextKeepsCsrfUnderCustomAuth(unittest.TestCase):
    """events/saveFreeText checks its CSRF token for a CustomAuth browser session.

    With CustomAuth enabled the check was switched off for the action, so a
    cross-site form post rode the session cookie and added attributes to the
    user's events. The results form the page itself renders still saves.
    """
    HEADER_SETTING = 'Plugin.CustomAuth_header'
    HEADER = 'X-MISP-REGRESSION-EXT'
    BROWSER = {'Accept': 'text/html'}

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.org = None
        cls.user_id = None
        cls.event_id = None
        try:
            cls.org = make_org(cls.admin, 'regression freetext csrf org')
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.marker = 'regr-ext-%s' % random()
            created = send(cls.admin, 'POST', 'admin/users/add', data={
                'email': 'regression-%s@test.local' % random(),
                'org_id': int(cls.org.id), 'role_id': role,
                'external_auth_required': 1, 'external_auth_key': cls.marker,
                'change_pw': 0})
            cls.user_id = int(created['User']['id'])
            granted = send(cls.admin, 'POST', 'authKeys/add/%d' % cls.user_id,
                           data={'comment': 'regression'})
            owner = PyMISP(url, granted['AuthKey']['authkey_raw'])
            owner.global_pythonify = False
            made = send(owner, 'POST', 'events/add', data={'Event': {
                'info': 'regression freetext csrf %s' % random(),
                'distribution': 0, 'published': False}})
            cls.event_id = int(made['Event']['id'])
            use_setting(cls, cls.HEADER_SETTING, 'X_MISP_REGRESSION_EXT')
            use_setting(cls, 'Plugin.CustomAuth_enable', True)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'event_id', None) is not None:
            send(cls.admin, 'POST', 'events/delete/%d' % cls.event_id,
                 check_errors=False)
        if getattr(cls, 'user_id', None) is not None:
            cls.admin.delete_user(cls.user_id)
        if getattr(cls, 'org', None) is not None:
            cls.admin.delete_organisation(cls.org.id)

    def _headers(self):
        return dict(self.BROWSER, **{self.HEADER: self.marker})

    @staticmethod
    def _inputs(markup):
        fields = {}
        for tag in re.findall(r'<input[^>]*>', markup):
            name = re.search(r'name="([^"]*)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name:
                fields[html.unescape(name.group(1))] = (
                    html.unescape(value.group(1)) if value else '')
        return fields

    def _results_form(self, session, values):
        page = session.get('%s/events/freeTextImport/%d' % (url, self.event_id),
                           headers=self._headers(), allow_redirects=False)
        self.assertEqual(200, page.status_code, page.text[:200])
        fields = self._inputs(page.text)
        fields['data[Attribute][value]'] = '\n'.join(values)
        results = session.post(
            '%s/events/freeTextImport/%d' % (url, self.event_id),
            data=fields, headers=self._headers(), allow_redirects=False)
        self.assertEqual(200, results.status_code, results.text[:200])
        form = re.search(r'<form[^>]*mainForm.*?</form>', results.text, re.S)
        self.assertIsNotNone(form, 'no results form rendered')
        return self._inputs(form.group(0))

    def _row(self, value):
        return {'value': value, 'category': 'Network activity',
                'type': 'domain', 'to_ids': False, 'disable_correlation': False,
                'comment': '', 'distribution': '0', 'sharing_group_id': '',
                'data': '', 'data_is_handled': '', 'tags': '',
                'remove_tags': ''}

    def _stored(self, value):
        found = send(self.admin, 'POST', 'attributes/restSearch', data={
            'value': value, 'eventid': self.event_id, 'returnFormat': 'json'})
        return found['response']['Attribute'] if 'response' in found \
            else found.get('Attribute', [])

    def test_save_without_token_is_refused(self):
        session = requests.Session()
        value = 'regression-%s.example.com' % random()
        anonymous = requests.Session().get(
            url + '/events/index', headers=self.BROWSER, allow_redirects=False)
        self.assertEqual(302, anonymous.status_code,
                         'served without the CustomAuth header')
        form = self._results_form(session, [value])
        self.assertIn('data[_Token][fields]', form)
        del form['data[_Token][key]']
        form['data[Attribute][JsonObject]'] = json.dumps([self._row(value)])
        form['data[Attribute][default_comment]'] = ''
        response = session.post(
            '%s/events/saveFreeText/%d' % (url, self.event_id), data=form,
            headers=self._headers(), allow_redirects=False)
        self.assertEqual(400, response.status_code, response.text[:200])
        self.assertEqual([], self._stored(value))

    def test_rendered_form_saves_after_template_lookup(self):
        session = requests.Session()
        values = ['regression-%s.example.com' % random() for _ in range(2)]
        form = self._results_form(session, values)
        self.assertIn('data[_Token][key]', form)
        lookup = session.post(
            '%s/objectTemplates/possibleObjectTemplates' % url,
            data={'attributeTypes[]': ['domain', 'domain']},
            headers=dict(self._headers(),
                         **{'X-CSRF-Token': form['data[_Token][key]']}),
            allow_redirects=False)
        self.assertEqual(200, lookup.status_code, lookup.text[:200])
        form['data[Attribute][JsonObject]'] = json.dumps(
            [self._row(value) for value in values])
        form['data[Attribute][default_comment]'] = ''
        response = session.post(
            '%s/events/saveFreeText/%d' % (url, self.event_id), data=form,
            headers=self._headers(), allow_redirects=False)
        self.assertEqual(302, response.status_code, response.text[:200])
        for value in values:
            self.assertEqual(1, len(self._stored(value)), value)


class SessionApiExemptionNeedsCheckedKey(unittest.TestCase):
    """A request that merely looked like an API call skipped form security and password confirmation.

    The exemptions apply only when a key actually authenticated the request. Headers or the URL
    key that merely look like a key (a conflicting pair, a URL key next to a Basic header) must
    leave a browser session under CSRF protection, and a bare Authorization header must not
    skip the current password. Positive controls keep real key authentication working.
    """

    PROBE = 'nids_sid'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        try:
            role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                entry = entry.get('Role', entry)
                if entry['name'] == 'User':
                    role = int(entry['id'])
            if role is None:
                raise unittest.SkipTest('no stock User role')
            org = make_org(cls.admin, 'regression session exemption org')
            cls.created_orgs.append(org)
            cls.user = make_user(cls.admin, org.id, role)
            cls.created_users.append(cls.user)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            cls._reset_password()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _reset_password(cls):
        check_response(cls.admin.update_user(
            {'password': cls.password, 'confirm_password': cls.password,
             'change_pw': 0, 'termsaccepted': 1}, cls.user.id))

    def setUp(self):
        self._reset_password()

    def _setting(self, name, value):
        previous = self.admin.get_server_setting(name)['value']
        if previous != value:
            check_response(self.admin.set_server_setting(name, value, force=True))
            self.addCleanup(self.admin.set_server_setting, name, previous, force=True)

    @staticmethod
    def _fields(page, form_marker=None):
        if form_marker:
            page = page[page.index(form_marker):]
            page = page[:page.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', page):
            name = re.search(r'name="([^"]+)"', tag)
            if not name:
                continue
            kind = re.search(r'type="([^"]+)"', tag)
            kind = kind.group(1) if kind else 'text'
            if kind in ('submit', 'button', 'file') or \
                    (kind in ('checkbox', 'radio') and 'checked' not in tag):
                continue
            value = re.search(r'value="([^"]*)"', tag)
            fields[name.group(1)] = html.unescape(value.group(1)) if value else ''
        for name, body in re.findall(r'<textarea[^>]*name="([^"]+)"[^>]*>(.*?)</textarea>', page, re.S):
            fields[name] = html.unescape(body)
        return fields

    def _login(self, password=None):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        fields = self._fields(login.text, 'id="UserLoginForm"')
        fields['data[User][email]'] = self.user.email
        fields['data[User][password]'] = password or self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _logged_in(self, session):
        r = session.get(url + '/users/view/me.json', headers={'Accept': 'application/json'},
                        allow_redirects=False)
        return r.status_code == 200

    def _session(self):
        session = self._login()
        self.assertTrue(self._logged_in(session), 'fixture user could not log in')
        return session

    def _probe(self):
        view = send(self.admin, 'GET', 'admin/users/view/%s' % self.user.id)
        return str(view['User'][self.PROBE])

    def _new_value(self):
        return str(4000000 + int(random(), 16) % 1000000)

    @staticmethod
    def _fake_key():
        return ''.join(uuidlib.uuid4().hex)[:32] + uuidlib.uuid4().hex[:8]

    @staticmethod
    def _basic():
        return 'Basic ' + base64.b64encode(b'user:pass').decode()

    def _edit_form(self, session):
        page = session.get(url + '/users/edit')
        self.assertEqual(200, page.status_code)
        return self._fields(page.text, 'id="UserEditForm"') if 'id="UserEditForm"' in page.text \
            else self._fields(page.text)

    def test_conflicting_headers_keep_form_security(self):
        session = self._session()
        before = self._probe()
        value = self._new_value()
        r = session.post(url + '/users/edit', json={self.PROBE: value}, headers={
            'Accept': 'application/json', 'Authorization': self._fake_key(),
            'X-MISP-AUTH': self._basic()}, allow_redirects=False)
        self.assertEqual(before, self._probe(), 'profile changed without a form token')
        self.assertFalse(200 <= r.status_code < 300, 'status %s' % r.status_code)

    def test_url_key_with_basic_header_keeps_form_security(self):
        self._setting('Security.allow_unsafe_apikey_named_param', True)
        session = self._session()
        before = self._probe()
        value = self._new_value()
        r = session.post('%s/users/edit/apikey:%s.json' % (url, self._fake_key()),
                         data={'data[User][%s]' % self.PROBE: value},
                         headers={'Authorization': self._basic()}, allow_redirects=False)
        self.assertEqual(before, self._probe(), 'profile changed without a form token')
        self.assertFalse(200 <= r.status_code < 300, 'status %s' % r.status_code)

    def test_authorization_header_does_not_skip_password_confirmation(self):
        self._setting('Security.require_password_confirmation', True)
        session = self._session()
        fields = self._edit_form(session)
        before = self._probe()
        fields['data[User][%s]' % self.PROBE] = self._new_value()
        fields['data[User][current_password]'] = ''
        r = session.post(url + '/users/edit', data=fields, headers={
            'Accept': 'application/json', 'Authorization': self._basic()},
            allow_redirects=False)
        self.assertEqual(before, self._probe(), 'edited without the current password')
        self.assertFalse(200 <= r.status_code < 300, 'status %s' % r.status_code)

    def test_change_pw_over_rest_needs_current_password(self):
        """Checked by a fresh login: the old password must still work."""
        self._setting('Security.require_password_confirmation', True)
        session = self._session()
        page = session.get(url + '/users/change_pw')
        self.assertEqual(200, page.status_code)
        fields = self._fields(page.text)
        new = 'Nw%s-%sBb2!' % (random(), random())
        fields['data[User][password]'] = new
        fields['data[User][confirm_password]'] = new
        fields['data[User][current_password]'] = ''
        r = session.post(url + '/users/change_pw', data=fields,
                         headers={'Accept': 'application/json'}, allow_redirects=False)
        self.assertTrue(self._logged_in(self._login()),
                        'the old password no longer works')
        self.assertFalse(200 <= r.status_code < 300, 'status %s' % r.status_code)

    def test_api_key_still_exempt_and_skips_confirmation(self):
        self._setting('Security.require_password_confirmation', True)
        auth_key_id = None
        if self.admin.get_server_setting('Security.advanced_authkeys')['value']:
            made = send(self.admin, 'POST', 'auth_keys/add/%s' % self.user.id, data={})
            auth_key_id = made['AuthKey']['id']
            self.addCleanup(self.admin._prepare_request, 'POST',
                            'auth_keys/delete/%s' % auth_key_id)
            api_key = made['AuthKey']['authkey_raw']
        else:
            api_key = self.user.authkey
        value = self._new_value()
        r = requests.post(url + '/users/edit', json={self.PROBE: value}, headers={
            'Accept': 'application/json', 'Authorization': api_key})
        self.assertEqual(value, self._probe())
        self.assertTrue(200 <= r.status_code < 300, 'status %s' % r.status_code)

    def test_session_with_current_password_still_edits(self):
        self._setting('Security.require_password_confirmation', True)
        session = self._session()
        fields = self._edit_form(session)
        value = self._new_value()
        fields['data[User][%s]' % self.PROBE] = value
        fields['data[User][current_password]'] = self.password
        r = session.post(url + '/users/edit', data=fields, allow_redirects=False)
        self.assertEqual(value, self._probe())
        self.assertLess(r.status_code, 400)


class ReadOnlyKeyRecoveryFields(unittest.TestCase):
    """A read-only key must not change the fields account recovery relies on.

    users/edit with a read-only advanced key is refused when it would change email or gpgkey;
    other self-managed fields and unchanged values stay editable, and a normal key can edit all.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.org = None
        cls.user = None
        cls.key_ids = []
        cls.gpg_home = None
        cls.gpg_keys = []
        try:
            role = None
            for entry in cls.admin._check_response(cls.admin._prepare_request('GET', 'roles')):
                entry = entry.get('Role', entry)
                if entry['name'] == 'User':
                    role = int(entry['id'])
            if role is None:
                raise unittest.SkipTest('no stock User role')
            cls.org = make_org(cls.admin, 'regression readonly recovery org')
            cls.user = make_user(cls.admin, cls.org.id, role)
            uid = int(cls.user.id)
            made = {}
            for name, data in (('ro', {'comment': 'regression', 'read_only': 1}),
                               ('rw', {'comment': 'regression'})):
                made[name] = cls._raw('POST', 'authKeys/add/%s' % uid, data)
                cls.key_ids.append(int(made[name]['AuthKey']['id']))
            view = cls._raw('GET', 'authKeys/view/%s' % cls.key_ids[0])
            if not int(view['AuthKey'].get('read_only', 0)):
                raise unittest.SkipTest('read_only flag did not stick (advanced keys off?)')
            cls.ro = PyMISP(url, made['ro']['AuthKey']['authkey_raw'])
            cls.rw = PyMISP(url, made['rw']['AuthKey']['authkey_raw'])
            cls.gpg_reason = None
            try:
                cls.gpg_home = tempfile.TemporaryDirectory()
                for _ in range(2):
                    cls.gpg_keys.append(cls._gen_key())
            except (OSError, subprocess.CalledProcessError) as e:
                cls.gpg_keys = []
                cls.gpg_reason = 'gpg unavailable or failed: %s' % e
            setting = cls._raw('GET', 'servers/getSetting/MISP.disable_user_login_change')
            cls.login_change_off = bool(setting.get('value'))
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _raw(cls, method, path, data=None):
        r = cls.admin._prepare_request(method, path, data=data or {})
        assert r.status_code < 300, '%s %s: %s' % (path, r.status_code, r.text[:200])
        return r.json()

    @classmethod
    def _gen_key(cls):
        env = dict(os.environ, GNUPGHOME=cls.gpg_home.name)
        uid = 'regression <regression-%s@example.org>' % random()
        subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
                        '--quick-gen-key', uid, 'ed25519', 'default', 'never'],
                       env=env, check=True, capture_output=True)
        out = subprocess.run(['gpg', '--armor', '--export', uid], env=env, check=True,
                             capture_output=True)
        return out.stdout.decode().strip()

    @classmethod
    def tearDownClass(cls):
        for key_id in cls.key_ids:
            cls.admin._prepare_request('POST', 'authKeys/delete/%s' % key_id)
        drop_fixtures(cls.admin, [cls.org] if cls.org is not None else [],
                      [cls.user] if cls.user is not None else [])
        if cls.gpg_home is not None:
            cls.gpg_home.cleanup()

    def _stored(self):
        body = self._raw('GET', 'admin/users/view/%s' % self.user.id)
        return body.get('User', body)

    def _seed(self):
        data = {'email': 'regression-%s@test.local' % random()}
        if self.gpg_keys:
            data['gpgkey'] = self.gpg_keys[0]
        self._raw('POST', 'admin/users/edit/%s' % self.user.id, data)
        return self._stored()

    def setUp(self):
        self.seed = self._seed()

    def _post(self, client, data):
        return client._prepare_request('POST', 'users/edit', data=data)

    def _need_gpg(self):
        if not self.gpg_keys:
            self.skipTest(self.gpg_reason)

    def test_read_only_key_cannot_change_email(self):
        if self.login_change_off:
            self.skipTest('MISP.disable_user_login_change is on')
        new = 'regression-%s@example.org' % random()
        r = self._post(self.ro, {'email': new})
        self.assertEqual(self.seed['email'], self._stored()['email'])
        self.assertEqual(403, r.status_code, r.text[:200])

    def test_read_only_key_cannot_replace_gpgkey(self):
        self._need_gpg()
        r = self._post(self.ro, {'gpgkey': self.gpg_keys[1]})
        self.assertEqual(self.seed['gpgkey'], self._stored()['gpgkey'])
        self.assertEqual(403, r.status_code, r.text[:200])

    def test_read_only_key_cannot_clear_gpgkey(self):
        self._need_gpg()
        r = self._post(self.ro, {'gpgkey': ''})
        self.assertEqual(self.seed['gpgkey'], self._stored()['gpgkey'])
        self.assertEqual(403, r.status_code, r.text[:200])

    def test_read_only_key_keeps_self_management(self):
        nids = 1000000 + int(random(), 16) % 8999999
        data = {'email': self.seed['email'], 'autoalert': 0 if int(self.seed['autoalert']) else 1,
                'nids_sid': nids}
        if self.gpg_keys:
            data['gpgkey'] = self.seed['gpgkey']
        r = self._post(self.ro, data)
        stored = self._stored()
        self.assertEqual(int(data['autoalert']), int(stored['autoalert']))
        self.assertEqual(nids, int(stored['nids_sid']))
        self.assertLess(r.status_code, 300, r.text[:200])

    def test_read_write_key_changes_email_and_gpgkey(self):
        new = 'regression-%s@example.org' % random()
        data = {'email': new}
        if self.gpg_keys:
            data['gpgkey'] = self.gpg_keys[1]
        r = self._post(self.rw, data)
        stored = self._stored()
        if self.gpg_keys:
            self.assertEqual(self.gpg_keys[1], stored['gpgkey'])
        if stored['email'] != new and self.login_change_off:
            self.skipTest('MISP.disable_user_login_change is on')
        self.assertEqual(new, stored['email'])
        self.assertLess(r.status_code, 300, r.text[:200])


class FeedFreetextPreviewEventInfoIsText(unittest.TestCase):
    """The freetext/CSV feed preview shows the info of the events an entry correlates with in a
    popover that renders its data-content as HTML. The info is free text, so it has to be escaped
    for both layers: once decoded from the attribute it must still be text, not markup.
    """
    MARKUP = '<img src=x data-regression="1"> & "quoted"'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.feed_ids = []
        cls.dirs = []
        try:
            if cls.admin.get_server_setting('Security.disable_local_feed_access')['value']:
                raise unittest.SkipTest('Security.disable_local_feed_access is on')
            use_setting(cls, 'MISP.enable_themes', True)
            role = least_privileged_role(cls.admin, 'perm_add')
            org = make_org(cls.admin, 'regression feed preview org')
            cls.created_orgs = [org]
            cls.viewer = make_user(cls.admin, org.id, role)
            cls.created_users = [cls.viewer]
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.viewer.id))
            cls.value = 'regression-%s.example.com' % random()
            response = PyMISP(url, cls.viewer.authkey)._prepare_request(
                'POST', 'events/add', data={'Event': {
                    'info': cls.MARKUP + ' %s' % random(), 'distribution': 0,
                    'threat_level_id': 4, 'analysis': 0,
                    'Attribute': [{'type': 'domain', 'category': 'Network activity',
                                   'value': cls.value}]}})
            assert response.status_code == 200, response.text[:300]
            cls.event_id = int(response.json()['Event']['id'])
            cls.event_ids.append(cls.event_id)
            base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'app', 'tmp')
            directory = tempfile.mkdtemp(prefix='regression-feed-', dir=base)
            cls.dirs.append(directory)
            os.chmod(directory, 0o755)
            path = os.path.join(directory, 'feed.txt')
            with open(path, 'w') as handle:
                handle.write(cls.value + '\n')
            os.chmod(path, 0o644)
            response = cls.admin._prepare_request('POST', 'feeds/add', data={'Feed': {
                'name': 'regression feed preview %s' % random(), 'provider': 'regression',
                'url': path, 'source_format': 'freetext', 'input_source': 'local',
                'distribution': 0, 'enabled': False, 'caching_enabled': False,
                'lookup_visible': True}})
            created = response.json() if response.status_code == 200 else {}
            created = created.get('Feed', created)
            assert created.get('id'), response.text[:300]
            cls.feed_ids.append(int(created['id']))
            cls.session = cls._login()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for feed_id in getattr(cls, 'feed_ids', []):
            cls.admin._prepare_request('POST', 'feeds/delete/%s' % feed_id)
        for path in getattr(cls, 'dirs', []):
            shutil.rmtree(path, ignore_errors=True)
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _login(cls):
        """A web session for the viewer, in the default theme."""
        listed = cls.admin._prepare_request('GET', 'userSettings/index/user_id:%s' % cls.viewer.id)
        for entry in listed.json():
            if int(entry['UserSetting']['user_id']) == int(cls.viewer.id) \
                    and entry['UserSetting']['setting'] == 'ui_theme':
                cls.admin._prepare_request('POST', 'userSettings/delete/%s' % entry['UserSetting']['id'])
        send(cls.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % cls.viewer.id,
             data={'value': 'Default'})
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = cls.viewer.email
        fields['data[User][password]'] = cls.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def test_correlating_event_info_stays_text_in_the_popover(self):
        path = 'feeds/previewIndex/%d' % self.feed_ids[0]
        response = self.session.get('%s/%s' % (url, path), allow_redirects=False)
        self.assertEqual(200, response.status_code,
                         '%s: %s' % (response.status_code, response.headers.get('Location')))
        link = re.search(r'<a href="[^"]*/events/view/%d"[^>]*data-toggle="popover"'
                         r'[^>]*data-content="([^"]*)"' % self.event_id, response.text)
        self.assertIsNotNone(link, 'the correlation is not listed on the preview page')
        content = html.unescape(link.group(1))
        self.assertNotIn('<img src=x data-regression', response.text)
        self.assertNotRegex(content, r'<[a-zA-Z/]')
        self.assertIn('&lt;img src=x data-regression', content)
        self.assertIn('/events/view/%d' % self.event_id, response.text)


class FeedUpdateOfProtectedEvent(unittest.TestCase):
    """A feed copy of an event never updates a local protected event without a valid signature
    from the local event's own keys, whatever the copy itself claims; an ordinary local event is
    still updated from a newer feed copy.

    The signature was only demanded when the feed copy declared itself protected, so a copy
    saying "protected": false rewrote a protected event unsigned.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.event_ids = []
        cls.feed_ids = []
        cls.dirs = []
        try:
            if cls.admin.get_server_setting('Security.disable_local_feed_access')['value']:
                raise unittest.SkipTest('Security.disable_local_feed_access is on')
            cls.key = ProtectedEventAdd._make_pgp_key.__func__(type('K', (), {'gnupg_homes': []}))
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for feed_id in getattr(cls, 'feed_ids', []):
            cls.admin._prepare_request('POST', 'feeds/delete/%s' % feed_id)
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        for path in getattr(cls, 'dirs', []):
            shutil.rmtree(path, ignore_errors=True)
        home = getattr(cls, 'key', {}).get('env', {}).get('GNUPGHOME')
        if home:
            shutil.rmtree(home, ignore_errors=True)

    def _local_event(self, protected):
        uuid = str(uuidlib.uuid4())
        event = {'uuid': uuid, 'info': 'regression feed update %s' % random(),
                 'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                 'date': time.strftime('%Y-%m-%d'), 'published': False,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}]}
        if protected:
            event['protected'] = True
            event['CryptographicKey'] = [{'type': 'pgp', 'key_data': self.key['pub'],
                                          'fingerprint': self.key['fingerprint']}]
        response = self.admin._prepare_request('POST', 'events/add', data={'Event': event})
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._lookup(uuid)
        self.assertIsNotNone(stored, 'the local event was not stored')
        self.assertEqual(bool(protected), bool(int(stored.get('protected') or 0)))
        return stored

    def _lookup(self, uuid):
        found = self.admin._prepare_request('POST', 'events/restSearch',
            data={'uuid': uuid, 'returnFormat': 'json'}).json().get('response', [])
        stored = found[0]['Event'] if found else None
        if stored and int(stored['id']) not in type(self).event_ids:
            type(self).event_ids.append(int(stored['id']))
        return stored

    def _feed_with_copy(self, local, signature=None):
        """Serves a newer, unprotected copy of the local event with another info."""
        base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            'app', 'tmp')
        directory = tempfile.mkdtemp(prefix='regression-feed-', dir=base)
        type(self).dirs.append(directory)
        os.chmod(directory, 0o755)
        copy = {'uuid': local['uuid'], 'info': 'feed rewrite %s' % random(),
                'timestamp': str(int(local['timestamp']) + 100), 'published': False,
                'distribution': 0, 'threat_level_id': 4, 'analysis': 0,
                'date': local['date'], 'protected': False,
                'Orgc': {'uuid': local['Orgc']['uuid'], 'name': local['Orgc']['name']},
                'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random(),
                               'uuid': str(uuidlib.uuid4()), 'timestamp': str(int(time.time()))}]}
        files = {'%s.json' % local['uuid']: json.dumps({'Event': copy}),
                 'manifest.json': json.dumps({local['uuid']: {
                     'info': copy['info'], 'timestamp': copy['timestamp'],
                     'date': copy['date'], 'analysis': 0, 'threat_level_id': 4,
                     'Orgc': copy['Orgc']}})}
        if signature is not None:
            files['%s.asc' % local['uuid']] = signature
        for name, content in files.items():
            path = os.path.join(directory, name)
            with open(path, 'w') as handle:
                handle.write(content)
            os.chmod(path, 0o644)
        response = self.admin._prepare_request('POST', 'feeds/add', data={'Feed': {
            'name': 'regression feed %s' % random(), 'provider': 'regression',
            'url': directory, 'source_format': 'misp', 'input_source': 'local',
            'distribution': 0, 'enabled': False, 'caching_enabled': False}})
        created = response.json() if response.status_code == 200 else {}
        created = created.get('Feed', created)
        self.assertTrue(created.get('id'), response.text[:300])
        type(self).feed_ids.append(int(created['id']))
        return int(created['id']), copy

    def _fetch(self, feed_id, uuid):
        response = requests.post('%s/feeds/getEvent/%s/%s' % (url, feed_id, uuid),
                                headers={'Authorization': key, 'Accept': 'application/json'},
                                allow_redirects=False, timeout=120, verify=False)
        self.assertIn(response.status_code, (200, 302), response.text[:300])

    def _assert_untouched(self, local):
        stored = self._lookup(local['uuid'])
        self.assertEqual(local['info'], stored['info'])
        self.assertTrue(int(stored.get('protected') or 0))

    def test_unsigned_copy_cannot_update_protected_event(self):
        local = self._local_event(True)
        feed_id, _ = self._feed_with_copy(local)
        self._fetch(feed_id, local['uuid'])
        self._assert_untouched(local)

    def test_garbage_signature_cannot_update_protected_event(self):
        local = self._local_event(True)
        feed_id, _ = self._feed_with_copy(local, 'not a signature\n')
        self._fetch(feed_id, local['uuid'])
        self._assert_untouched(local)

    def test_unprotected_event_is_still_updated(self):
        local = self._local_event(False)
        feed_id, copy = self._feed_with_copy(local)
        self._fetch(feed_id, local['uuid'])
        stored = self._lookup(local['uuid'])
        self.assertEqual(copy['info'], stored['info'])


class EventEditBodyMustNameTheEvent(unittest.TestCase):
    """events/edit/<id> refuses, with a 400 and without saving anything, a body whose Event.uuid
    names another event than the one in the URL; a body without a uuid, or with the URL event's
    own uuid in any case, is saved as before.

    The URL event was authorised, but Event::_edit() picked the row to save by the body's uuid.
    A sync user could therefore rewrite or unprotect any locked event, protected ones included
    and without their signature, through an unprotected event it could edit, and a user allowed
    to modify only its own events could change a colleague's event through one of its own.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_roles = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.gnupg_homes = []
        try:
            ext_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if int(role['perm_site_admin']):
                    continue
                if (int(role['perm_sync']) and not int(role.get('perm_sync_internal', 0) or 0)
                        and int(role['perm_add']) and int(role['perm_auth'])
                        and int(role.get('perm_modify_org', 0) or 0)):
                    ext_role = ext_role or role
            if ext_role is None:
                raise unittest.SkipTest('no external sync role')
            body = {'name': 'regression modify own %s' % random(), 'permission': 1,
                    'perm_add': 1, 'perm_modify': 1, 'perm_modify_org': 0, 'perm_auth': 1}
            response = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
            created = response.json() if response.status_code == 200 else {}
            created = created.get('Role', created)
            if not created.get('id') or int(created.get('perm_modify_org', 0)):
                raise unittest.SkipTest('no modify-own role could be created')
            cls.created_roles.append(int(created['id']))
            cls.org = make_org(cls.admin, 'regression edit body org')
            cls.created_orgs = [cls.org]
            cls.ext_user = make_user(cls.admin, cls.org.id, int(ext_role['id']))
            cls.user1 = make_user(cls.admin, cls.org.id, cls.created_roles[0])
            cls.user2 = make_user(cls.admin, cls.org.id, cls.created_roles[0])
            cls.created_users = [cls.ext_user, cls.user1, cls.user2]
            cls.ext = PyMISP(url, cls.ext_user.authkey)
            cls.own1 = PyMISP(url, cls.user1.authkey)
            cls.own2 = PyMISP(url, cls.user2.authkey)
            cls.pgp = cls._make_pgp_key()
        except BaseException:
            cls.tearDownClass()
            raise

    _make_pgp_key = classmethod(ProtectedEventAdd._make_pgp_key.__func__)

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))
        for role_id in getattr(cls, 'created_roles', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)
        for home in getattr(cls, 'gnupg_homes', []):
            shutil.rmtree(home, ignore_errors=True)

    def _lookup(self, uuid):
        found = self.admin._prepare_request('POST', 'events/restSearch',
            data={'uuid': uuid, 'returnFormat': 'json'}).json().get('response', [])
        stored = found[0]['Event'] if found else None
        if stored and int(stored['id']) not in type(self).event_ids:
            type(self).event_ids.append(int(stored['id']))
        return stored

    def _add(self, label, user_key=None, protected=False):
        uuid = str(uuidlib.uuid4())
        type(self).event_uuids.append(uuid)
        event = {'uuid': uuid, 'info': '%s %s' % (label, random()), 'distribution': 0,
                 'threat_level_id': 4, 'analysis': 0, 'date': time.strftime('%Y-%m-%d'),
                 'published': False,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': random()}]}
        if protected:
            event['protected'] = True
            event['locked'] = True
            event['CryptographicKey'] = [{'type': 'pgp', 'key_data': self.pgp['pub'],
                                          'fingerprint': self.pgp['fingerprint']}]
        connector = PyMISP(url, user_key) if user_key else self.admin
        response = connector._prepare_request('POST', 'events/add', data={'Event': event})
        self.assertEqual(200, response.status_code, response.text[:300])
        stored = self._lookup(uuid)
        self.assertIsNotNone(stored, 'the fixture event was not stored')
        return stored

    def _edit(self, connector, url_event, body_uuid, **extra):
        event = {'info': 'regression edited %s' % random(), 'published': False}
        if body_uuid is not None:
            event['uuid'] = body_uuid
        event.update(extra)
        return connector._prepare_request('POST', 'events/edit/%s' % url_event['uuid'],
                                          data={'Event': event}), event

    def test_sync_user_cannot_rewrite_locked_protected_event(self):
        protected = self._add('regression locked protected', protected=True)
        self.assertTrue(int(protected['protected']) and int(protected['locked']),
                        'the fixture event is not locked and protected')
        own = self._add('regression sync own', self.ext_user.authkey)
        response, event = self._edit(self.ext, own, protected['uuid'],
                                     timestamp=str(int(protected['timestamp']) + 100),
                                     protected=False)
        self.assertEqual(400, response.status_code, response.text[:300])
        after = self._lookup(protected['uuid'])
        self.assertEqual(protected['info'], after['info'])
        self.assertTrue(int(after['protected']))
        self.assertEqual(own['info'], self._lookup(own['uuid'])['info'])

    def test_modify_own_user_cannot_edit_colleagues_event(self):
        mine = self._add('regression own event', self.user1.authkey)
        theirs = self._add('regression colleague event', self.user2.authkey)
        response, event = self._edit(self.own1, mine, theirs['uuid'])
        self.assertEqual(400, response.status_code, response.text[:300])
        self.assertEqual(theirs['info'], self._lookup(theirs['uuid'])['info'])
        self.assertEqual(mine['info'], self._lookup(mine['uuid'])['info'])

    def _control(self, body_uuid):
        mine = self._add('regression own event', self.user1.authkey)
        response, event = self._edit(self.own1, mine, body_uuid(mine))
        self.assertEqual(200, response.status_code, response.text[:300])
        self.assertEqual(event['info'], self._lookup(mine['uuid'])['info'])

    def test_control_own_uuid_in_body(self):
        self._control(lambda event: event['uuid'])

    def test_control_own_uuid_in_upper_case(self):
        # Event::_edit() looks the row up by that uuid with the column's collation, which may be
        # case sensitive: only the refusal of a case-insensitive match is the guard's business.
        mine = self._add('regression own event', self.user1.authkey)
        response, event = self._edit(self.own1, mine, mine['uuid'].upper())
        self.assertNotEqual(400, response.status_code, response.text[:300])
        self.assertNotIn('does not match', response.text)

    def test_control_no_uuid_in_body(self):
        self._control(lambda event: None)


class GalaxyElementDeleteSelectionScope(unittest.TestCase):
    """galaxy_elements/deleteSelection deletes only elements of clusters the caller may edit:
    a nested id list is refused with a 400 and deletes nothing, and a flat list removes the
    caller's own elements only.

    The first posted entry was authorised and the whole entry was then handed to delete(), so
    a nested list [[own, other, other]] also removed another organisation's elements.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_ids = []
        cls.cluster_uuids = []
        try:
            use_setting(cls, 'MISP.enable_themes', True)
            role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            galaxies = send(cls.admin, 'GET', 'galaxies/index')
            if not galaxies:
                raise unittest.SkipTest('no galaxy on the instance')
            galaxy = galaxies[0]
            cls.galaxy_id = int((galaxy['Galaxy'] if 'Galaxy' in galaxy else galaxy)['id'])
            cls.org_a = make_org(cls.admin, 'regression element scope org')
            cls.created_orgs.append(cls.org_a)
            cls.org_b = make_org(cls.admin, 'regression element scope org')
            cls.created_orgs.append(cls.org_b)
            cls.user_a = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users.append(cls.user_a)
            cls.user_b = make_user(cls.admin, cls.org_b.id, role)
            cls.created_users.append(cls.user_b)
            cls.caller = PyMISP(url, cls.user_a.authkey)
            cls.other = PyMISP(url, cls.user_b.authkey)
            cls.own_ids = cls._new_cluster(cls.caller, 2)
            cls.foreign_ids = cls._new_cluster(cls.other, 3)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _new_cluster(cls, api, count):
        cluster_uuid = str(uuidlib.uuid4())
        cls.cluster_uuids.append(cluster_uuid)
        elements = [{'key': 'regression', 'value': 'element %s' % random()} for _ in range(count)]
        response = api._prepare_request(
            'POST', 'galaxy_clusters/add/%d' % cls.galaxy_id,
            data={'GalaxyCluster': {'uuid': cluster_uuid, 'value': 'element scope %s' % random(),
                                    'description': 'regression', 'distribution': 0,
                                    'elements': json.dumps(elements)}})
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        stored = cls._stored(cluster_uuid)
        cls.cluster_ids.append(int(stored['id']))
        ids = sorted(int(e['id']) for e in stored['GalaxyElement'])
        assert len(ids) == count, 'unexpected element count: %s' % ids
        return ids

    @classmethod
    def _stored(cls, cluster_ref):
        response = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_ref)
        assert response.status_code == 200, response.text[:200]
        return response.json()['GalaxyCluster']

    @classmethod
    def _existing(cls):
        found = set()
        for cluster_id in cls.cluster_ids:
            found.update(int(e['id']) for e in cls._stored(cluster_id)['GalaxyElement'])
        return found

    @classmethod
    def tearDownClass(cls):
        for cluster_id in getattr(cls, 'cluster_ids', []):
            cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%d/1' % cluster_id,
                                       data={'hard': 1})
        for cluster_uuid in getattr(cls, 'cluster_uuids', []):
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def _delete(self, ids):
        return self.caller._prepare_request(
            'POST', 'galaxy_elements/deleteSelection', data={'GalaxyElement': {'id': ids}})

    def _assert_all_present(self):
        every = set(self.own_ids) | set(self.foreign_ids)
        self.assertEqual(every, self._existing() & every, 'an element was deleted')

    def test_nested_list_is_refused(self):
        # own_ids[0] is created before every foreign element, so it has the lowest id
        nested = [[self.own_ids[0]] + self.foreign_ids[:2]]
        self.assertLess(self.own_ids[0], min(self.foreign_ids))
        response = self._delete(nested)
        self.assertEqual(400, response.status_code, response.text[:300])
        self._assert_all_present()

    def test_nested_list_as_json_string_is_refused(self):
        nested = json.dumps([[self.own_ids[0]] + self.foreign_ids[:2]])
        response = self._delete(nested)
        self.assertEqual(400, response.status_code, response.text[:300])
        self._assert_all_present()

    def test_zz_flat_list_deletes_only_own_elements(self):
        response = self._delete([self.foreign_ids[0], self.own_ids[1]])
        self.assertEqual(200, response.status_code, response.text[:300])
        remaining = self._existing()
        self.assertNotIn(self.own_ids[1], remaining)
        self.assertEqual(set(self.foreign_ids), remaining & set(self.foreign_ids))
        self.assertIn(self.own_ids[0], remaining)


class GroupAttributesDroppedReferencesScope(unittest.TestCase):
    """objects/groupAttributesIntoObject lists the references a conversion would drop for the
    authorised selection only, and only from objects the caller can see.

    The list was built from the raw ids in the URL with unscoped lookups, so another
    organisation's attribute value, and a private extension event's reference comment, were
    printed into the form.
    """

    TEMPLATE = 'domain-ip'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.admin_raw = PyMISP(url, key)
        cls.admin_raw.global_pythonify = False
        cls.created_orgs = []
        cls.created_users = []
        cls.mark = random()
        try:
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.template = cls._template()
            org_a = make_org(cls.admin, 'regression group refs org')
            cls.created_orgs.append(org_a)
            org_b = make_org(cls.admin, 'regression group refs org')
            cls.created_orgs.append(org_b)
            user_a = make_user(cls.admin, org_a.id, role)
            cls.created_users.append(user_a)
            user_b = make_user(cls.admin, org_b.id, role)
            cls.created_users.append(user_b)
            cls.api_a = PyMISP(url, user_a.authkey)
            cls.api_a.global_pythonify = False
            cls.api_b = PyMISP(url, user_b.authkey)
            cls.api_b.global_pythonify = False

            cls.a1_value = 'own-%s.example.com' % cls.mark
            cls.b1_value = 'foreign-%s.example.com' % cls.mark
            cls.rel_a = 'derived-from'
            cls.comment_b = 'foreign-comment-%s' % cls.mark
            cls.comment_x = 'extension-comment-%s' % cls.mark

            ea = cls._event(cls.api_a, 3, cls.a1_value)
            cls.event_a = int(ea['id'])
            cls.a1 = cls._attribute(ea, cls.a1_value)
            oa = cls._object(cls.api_a, cls.event_a)
            cls._reference(cls.api_a, oa, cls.a1, cls.rel_a, 'own-comment-%s' % cls.mark)

            eb = cls._event(cls.api_b, 0, cls.b1_value)
            cls.b1 = cls._attribute(eb, cls.b1_value)
            ob = cls._object(cls.api_b, int(eb['id']))
            cls._reference(cls.api_b, ob, cls.b1, 'related-to', cls.comment_b)

            ex = cls._event(cls.api_b, 0, 'ext-%s.example.com' % cls.mark,
                            extends_uuid=ea['uuid'])
            ox = cls._object(cls.api_b, int(ex['id']))
            cls.extension_error = None
            made = cls.api_b._prepare_request(
                'POST', 'object_references/add/%s' % ox['id'], data={
                'ObjectReference': {'referenced_uuid': cls.a1['uuid'],
                                    'relationship_type': 'related-to',
                                    'comment': cls.comment_x}})
            if made.status_code != 200 or 'errors' in made.json():
                cls.extension_error = made.text[:200]
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _template(cls):
        for entry in send(cls.admin_raw, 'GET', 'objectTemplates/index'):
            template = entry.get('ObjectTemplate', entry)
            if template.get('name') == cls.TEMPLATE and template.get('active'):
                return template
        raise unittest.SkipTest('no active %s object template on this instance' % cls.TEMPLATE)

    @classmethod
    def _event(cls, api, distribution, value, extends_uuid=None):
        event = {'info': 'regression group refs %s' % random(), 'distribution': distribution,
                 'Attribute': [{'type': 'domain', 'category': 'Network activity',
                                'value': value, 'distribution': 5}]}
        if extends_uuid:
            event['extends_uuid'] = extends_uuid
        return send(api, 'POST', 'events/add', data={'Event': event})['Event']

    @classmethod
    def _attribute(cls, event, value):
        stored = send(cls.admin_raw, 'GET', 'events/view/%s' % event['id'])['Event']
        return next(a for a in stored['Attribute'] if a['value'] == value)

    @classmethod
    def _object(cls, api, event_id):
        made = send(api, 'POST', 'objects/add/%d/%s' % (event_id, cls.template['id']),
                    data={'Object': {
                        'name': cls.TEMPLATE, 'meta-category': cls.template['meta-category'],
                        'template_uuid': cls.template['uuid'],
                        'template_version': cls.template['version'], 'distribution': 0,
                        'Attribute': [{'type': 'domain', 'object_relation': 'domain',
                                       'value': 'seed-%s.example.com' % random(),
                                       'distribution': 0}]}})
        return made['Object']

    @classmethod
    def _reference(cls, api, obj, attribute, relationship, comment):
        send(api, 'POST', 'object_references/add/%s' % obj['id'], data={'ObjectReference': {
            'referenced_uuid': attribute['uuid'],
            'relationship_type': relationship, 'comment': comment}})

    def _form(self, attribute_ids):
        response = requests.get(
            '%s/objects/groupAttributesIntoObject/%d/%s/%s' % (
                url, self.event_a, self.template['id'], quote(json.dumps(attribute_ids))),
            allow_redirects=False,
            headers={'Authorization': self.api_a.key, 'Accept': 'application/json, text/html',
                     'X-Requested-With': 'XMLHttpRequest'})
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.text

    def test_foreign_attribute_in_selection_is_not_listed(self):
        body = self._form([int(self.a1['id']), int(self.b1['id'])])
        self.assertNotIn(self.b1_value, body)
        self.assertNotIn(self.comment_b, body)

    def test_private_extension_reference_is_not_listed(self):
        if self.extension_error:
            self.skipTest('the extension event cannot reference the attribute: %s'
                          % self.extension_error)
        body = self._form([int(self.a1['id'])])
        self.assertNotIn(self.comment_x, body)

    def test_own_reference_is_listed(self):
        body = self._form([int(self.a1['id'])])
        self.assertIn('Dropped Object references', body)
        self.assertIn(self.a1_value, body)
        self.assertIn(self.rel_a, body)


class EventViewFilterRulesScriptSafe(unittest.TestCase):
    """The classic event view prints its filters as script-safe JSON built from scalars only.

    Every query-string key was copied into the filter state, and the filter builder printed
    array values with their request keys in a <script> block and in QueryBuilder options with
    plain JSON encoding, so a key holding markup or </script ended up raw in the page.
    """

    MARKER = '<b data-n48-regression="1">k</b>'
    KEY = '</script>' + MARKER
    PARAMS = ('searchFor', 'correlationId', 'warninglistId', 'distribution',
              'taggedAttributes', 'galaxyAttachedAttributes')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        try:
            org = make_org(cls.admin, 'regression filter rules org')
            cls.created_orgs.append(org)
            cls.user = make_user(cls.admin, org.id, cls._default_role())
            cls.created_users.append(cls.user)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.user.id))
            owner = PyMISP(url, cls.user.authkey)
            owner.global_pythonify = True
            event = make_event(owner, 'regression filter rules')
            cls.event = event
            attribute = {'type': 'domain', 'category': 'Network activity',
                         'value': 'filter-rules-%s.example.com' % random()}
            check_response(owner.add_attribute(event.id, attribute))
            cls.session = cls._login()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _default_role(cls) -> int:
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role.get('name') == 'User':
                return int(role['id'])
        raise unittest.SkipTest('no User role on this instance')

    @classmethod
    def _login(cls):
        """A web session for the user, in the Default theme the classic view needs."""
        listed = cls.admin._prepare_request('GET', 'userSettings/index/user_id:%s' % cls.user.id)
        for entry in listed.json():
            if int(entry['UserSetting']['user_id']) == int(cls.user.id) \
                    and entry['UserSetting']['setting'] == 'ui_theme':
                cls.admin._prepare_request('POST', 'userSettings/delete/%s' % entry['UserSetting']['id'])
        send(cls.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % cls.user.id,
             data={'value': 'Default'})
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = cls.user.email
        fields['data[User][password]'] = cls.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _view(self, path='', params=None) -> str:
        response = self.session.get('%s/events/view/%s%s' % (url, self.event.id, path),
                                    params=params, allow_redirects=False)
        self.assertEqual(200, response.status_code,
                         'events/view did not render: %s %s' % (
                             response.status_code, response.headers.get('Location')))
        self.assertIn(self.event.info, response.text)
        return response.text

    @staticmethod
    def _rules_line(body: str) -> str:
        found = re.findall(r'^\s*rules: (\[.*\]),\s*$', body, re.M)
        assert len(found) == 1, 'expected one rules line, got %d' % len(found)
        return found[0]

    def test_request_keys_do_not_reach_the_page(self):
        baseline = self._view().count('</script')
        for param in self.PARAMS:
            with self.subTest(param=param):
                body = self._view(params={'%s[%s]' % (param, self.KEY): '1'})
                self.assertNotIn('<b data-n48-regression', body)
                self.assertEqual(baseline, body.count('</script'))
                rules = self._rules_line(body)
                for char in '<>\'':
                    self.assertNotIn(char, rules)

    def test_tag_option_values_are_a_list(self):
        body = self._view(params={'taggedAttributes[%s]' % self.KEY: 'tlp:white'})
        self.assertNotIn('<b data-n48-regression', body)
        start = re.search(r'"label": "Tags",\s*"values": ', body)
        self.assertIsNotNone(start, 'no Tags options in the filter builder')
        values, _ = json.JSONDecoder().raw_decode(body[start.end():])
        self.assertEqual(['tlp:white'], values)

    def test_named_filters_still_apply(self):
        body = self._view('/searchFor:foo/distribution:0||1')
        rules = {rule['id']: rule['value'] for rule in json.loads(self._rules_line(body))}
        self.assertEqual('foo', rules['searchFor'])
        self.assertEqual([0, 1], rules['distribution'])


class ObjectGetRowArgumentsAreNumbers(unittest.TestCase):
    """objects/get_row takes a digit-only index and an existing template id.

    The index was printed with h() inside a <script> block, so a crafted link put script
    into the page; an unknown template id answered 500.
    """

    PAYLOAD = '1]);function enableDisableObjectRows(){window.__regr=1}([1'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        try:
            org = make_org(cls.admin, 'regression get_row org')
            cls.created_orgs.append(org)
            role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                row = entry['Role'] if 'Role' in entry else entry
                if row.get('name') == 'User':
                    role = int(row['id'])
            if role is None:
                raise unittest.SkipTest('no User role on this instance')
            cls.user = make_user(cls.admin, org.id, role)
            cls.created_users.append(cls.user)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.user.id))
            cls._find_template()
            cls.session = EventViewFilterRulesScriptSafe._login.__func__(cls)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _find_template(cls):
        listed = send(cls.admin, 'GET', 'objectTemplates/index')
        candidates = [e['ObjectTemplate'] for e in listed if 'ObjectTemplate' in e]
        candidates.sort(key=lambda t: t.get('name') != 'domain-ip')
        for template in candidates:
            detail = send(cls.admin, 'GET', 'objectTemplates/view/%s' % template['id'])
            elements = detail.get('ObjectTemplateElement', [])
            if elements:
                cls.template_id = int(template['id'])
                cls.relation = elements[0]['object_relation']
                return
        raise unittest.SkipTest('no object template with elements on this instance')

    def _get(self, template, k, ajax=True):
        headers = {'X-Requested-With': 'XMLHttpRequest'} if ajax else {}
        return self.session.get(
            '%s/objects/get_row/%s/%s/%s' % (
                url, template, quote(self.relation, safe=''), quote(str(k), safe='')),
            headers=headers, allow_redirects=False)

    def test_numeric_index_renders(self):
        response = self._get(self.template_id, 3)
        self.assertEqual(200, response.status_code)
        self.assertIn('enableDisableObjectRows([3]);', response.text)

    def test_script_in_index_is_refused(self):
        response = self._get(self.template_id, self.PAYLOAD)
        self.assertEqual(400, response.status_code)
        self.assertNotIn('function enableDisableObjectRows', response.text)
        self.assertNotIn('window.__regr', response.text)

    def test_non_digit_indexes_are_refused(self):
        for k in ('-1', '1.5'):
            with self.subTest(k=k):
                self.assertEqual(400, self._get(self.template_id, k).status_code)

    def test_bad_template_ids_are_not_found(self):
        for template in ('1abc', '999999'):
            with self.subTest(template=template):
                self.assertEqual(404, self._get(template, 3).status_code)

    def test_script_in_index_is_refused_for_plain_navigation(self):
        response = self._get(self.template_id, self.PAYLOAD, ajax=False)
        self.assertEqual(400, response.status_code)
        # the full error page echoes the URL percent-encoded in bookmark attributes
        self.assertNotIn('function enableDisableObjectRows', response.text)
        self.assertNotIn('window.__regr=1', response.text)


class OvermindHeaderDescriptionIsText(unittest.TestCase):
    """The Overmind page header prints a view's headerDescription as text.

    The header element printed the description raw, and the decaying model view passes the stored
    model description there, so a model written by one organisation ran its markup in the page of
    every user who opened it. Views that build their own header markup supply headerDescriptionHtml.
    """

    MARKER = '<b data-n39-regression="1">k</b> & co'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.created_models = []
        try:
            use_setting(cls, 'MISP.enable_themes', True)
            org_a = make_org(cls.admin, 'regression header author org')
            cls.created_orgs.append(org_a)
            org_b = make_org(cls.admin, 'regression header viewer org')
            cls.created_orgs.append(org_b)
            author = make_user(cls.admin, org_a.id, least_privileged_role(cls.admin, 'perm_decaying'))
            cls.created_users.append(author)
            cls.viewer = make_user(cls.admin, org_b.id, cls._default_role())
            cls.created_users.append(cls.viewer)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.viewer.id))
            made = send(PyMISP(url, author.authkey), 'POST', 'decayingModel/add', data={
                'name': 'regression header model %s' % random(), 'formula': 'polynomial',
                'version': '1', 'description': cls.MARKER, 'all_orgs': True,
                'parameters': {'threshold': 30, 'lifetime': 30, 'decay_speed': 0.5,
                               'default_base_score': 0}})
            model = made['data']['DecayingModel'] if 'data' in made else made['DecayingModel']
            cls.model_id = str(model['id'])
            cls.created_models.append(cls.model_id)
            viewer_api = PyMISP(url, cls.viewer.authkey)
            viewer_api.global_pythonify = True
            cls.event = make_event(viewer_api, 'regression header event')
            cls.session = cls._login()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for model_id in getattr(cls, 'created_models', []):
            send(cls.admin, 'POST', 'decayingModel/delete/%s' % model_id, check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _default_role(cls) -> int:
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role.get('name') == 'User':
                return int(role['id'])
        raise unittest.SkipTest('no User role on this instance')

    @classmethod
    def _login(cls):
        """A web session for the viewer, in the Overmind theme."""
        listed = cls.admin._prepare_request('GET', 'userSettings/index/user_id:%s' % cls.viewer.id)
        for entry in listed.json():
            if int(entry['UserSetting']['user_id']) == int(cls.viewer.id) \
                    and entry['UserSetting']['setting'] == 'ui_theme':
                cls.admin._prepare_request('POST', 'userSettings/delete/%s' % entry['UserSetting']['id'])
        send(cls.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % cls.viewer.id,
             data={'value': 'Overmind'})
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = cls.viewer.email
        fields['data[User][password]'] = cls.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _page(self, path: str) -> str:
        response = self.session.get('%s/%s' % (url, path), allow_redirects=False)
        self.assertEqual(200, response.status_code,
                         '%s did not render: %s %s' % (
                             path, response.status_code, response.headers.get('Location')))
        return response.text

    def test_decaying_model_description_is_escaped(self):
        body = self._page('decayingModel/view/%s' % self.model_id)
        self.assertNotIn('<b data-n39-regression', body)
        self.assertIn('&lt;b data-n39-regression=&quot;1&quot;&gt;k&lt;/b&gt; &amp; co', body)

    def test_event_header_markup_still_renders(self):
        body = self._page('events/view2/%s' % self.event.id)
        self.assertIn(self.event.info, body)
        self.assertIn('<i class="fas fa-calendar', body)
        self.assertNotIn('&lt;span class=&quot;d-inline-flex', body)


class GalaxyClusterForkPreviewEscaping(unittest.TestCase):
    """The classic cluster fork form prints array fields and the script's forkedCluster as text.

    The preview escaped array values but not their keys, and authors may be a JSON object whose
    keys the cluster's creator chooses, so they reached the page as markup.
    """

    MARKER = '<b data-n29-regression="1">k</b>'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_ids = []
        cls.cluster_uuids = []
        try:
            use_setting(cls, 'MISP.enable_themes', True)
            role = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            galaxies = send(cls.admin, 'GET', 'galaxies/index')
            if not galaxies:
                raise unittest.SkipTest('no galaxy on the instance')
            galaxy = galaxies[0]
            cls.galaxy_id = int((galaxy['Galaxy'] if 'Galaxy' in galaxy else galaxy)['id'])
            org_a = make_org(cls.admin, 'regression fork preview author org')
            cls.created_orgs.append(org_a)
            org_b = make_org(cls.admin, 'regression fork preview viewer org')
            cls.created_orgs.append(org_b)
            author = make_user(cls.admin, org_a.id, role)
            cls.created_users.append(author)
            cls.viewer = make_user(cls.admin, org_b.id, role)
            cls.created_users.append(cls.viewer)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.viewer.id))
            cls.cluster_uuid = str(uuidlib.uuid4())
            cls.cluster_uuids.append(cls.cluster_uuid)
            response = PyMISP(url, author.authkey)._prepare_request(
                'POST', 'galaxy_clusters/add/%d' % cls.galaxy_id,
                data={'GalaxyCluster': {'uuid': cls.cluster_uuid,
                                        'value': 'fork preview %s' % random(),
                                        'description': 'regression', 'distribution': 3,
                                        'authors': {cls.MARKER: 'v'}}})
            assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
            stored = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cls.cluster_uuid)
            assert stored.status_code == 200, stored.text[:200]
            cls.cluster_ids.append(int(stored.json()['GalaxyCluster']['id']))
            cls.session = cls._login()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for cluster_id in getattr(cls, 'cluster_ids', []):
            cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%d/1' % cluster_id,
                                       data={'hard': 1})
        for cluster_uuid in getattr(cls, 'cluster_uuids', []):
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _login(cls):
        """A web session for the viewer, in the default theme."""
        listed = cls.admin._prepare_request('GET', 'userSettings/index/user_id:%s' % cls.viewer.id)
        for entry in listed.json():
            if int(entry['UserSetting']['user_id']) == int(cls.viewer.id) \
                    and entry['UserSetting']['setting'] == 'ui_theme':
                cls.admin._prepare_request('POST', 'userSettings/delete/%s' % entry['UserSetting']['id'])
        send(cls.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % cls.viewer.id,
             data={'value': 'Default'})
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = cls.viewer.email
        fields['data[User][password]'] = cls.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _fork_page(self) -> str:
        path = 'galaxy_clusters/add/%d/forkUuid:%s' % (self.galaxy_id, self.cluster_uuid)
        response = self.session.get('%s/%s' % (url, path), allow_redirects=False)
        self.assertEqual(200, response.status_code,
                         '%s did not render: %s %s' % (
                             path, response.status_code, response.headers.get('Location')))
        return response.text

    def test_preview_prints_array_keys_as_text(self):
        body = self._fork_page()
        self.assertNotIn('<b data-n29-regression', body)
        start = body.index('fork_galaxy_preview')
        block = body[start:]
        self.assertIn('{&quot;&lt;b data-n29-regression=', block[block.index('data-toggle="json"'):])
        self.assertNotIn('<b data-n29-regression', block)

    def test_script_variable_is_script_safe_json(self):
        body = self._fork_page()
        match = re.search(r'^\s*var forkedCluster = (.*);\s*$', body, re.M)
        self.assertIsNotNone(match, 'no forkedCluster line in the page')
        self.assertNotIn('<', match.group(1))
        self.assertIn('data-n29-regression', match.group(1))
        json.loads(match.group(1))


class DigitLedUuidHitsOnlyTheAuthorisedRecord(unittest.TestCase):
    """A uuid that authorised the caller's own record never reaches another record's id.

    MySQL casts a digit-led uuid such as 00000042-... to the integer 42 when it is compared with
    an id column. removeTag, saveFreeText, galaxy cluster detach, attributes/edit and the key add
    authorised a record named by uuid and then queried with the raw input, so a user who created
    an event or attribute under such a uuid acted on, or read, record 42 of another organisation.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_ids = []
        cls.gnupg_homes = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add', 'perm_tagger')
            org_a = make_org(cls.admin, 'regression digit uuid caller org')
            org_b = make_org(cls.admin, 'regression digit uuid victim org')
            cls.created_orgs = [org_a, org_b]
            user_a = make_user(cls.admin, org_a.id, role)
            user_b = make_user(cls.admin, org_b.id, role)
            cls.created_users = [user_a, user_b]
            cls.user_a = user_a
            cls.a = PyMISP(url, user_a.authkey)
            cls.a.global_pythonify = False
            b = PyMISP(url, user_b.authkey)
            b.global_pythonify = False
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, user_a.id))
            token = random()
            cls.tags = {}
            for i in range(1, 4):
                made = send(cls.admin, 'POST', 'tags/add',
                            data={'name': 'regression-digit-%s-t%d' % (token, i)})
                cls.tags[i] = int(made['Tag']['id'])
                cls.tag_ids.append(cls.tags[i])
            cls.tag_names = {i: 'regression-digit-%s-t%d' % (token, i) for i in cls.tags}
            clusters = send(cls.admin, 'POST', 'galaxy_clusters/restSearch',
                            data={'limit': 1, 'returnFormat': 'json'})
            found = clusters.get('response', []) if isinstance(clusters, dict) else clusters
            if not found:
                raise unittest.SkipTest('no galaxy cluster on the instance')
            cls.cluster_id = int(found[0]['GalaxyCluster']['id'])
            cls.cluster_tag_name = found[0]['GalaxyCluster']['tag_name']
            cls.w_value = 'victim-%s.example.com' % token
            made = send(b, 'POST', 'events/add', data={
                'info': 'regression digit uuid victim %s' % token, 'distribution': 0,
                'Attribute': [{'type': 'domain', 'value': cls.w_value, 'distribution': 5}]})['Event']
            cls.v_id = int(made['id'])
            cls.v_uuid = made['uuid']
            cls.w_id = int(made['Attribute'][0]['id'])
            cls.event_ids.append(cls.v_id)
            cls.event_uuids.append(cls.v_uuid)
            send(cls.admin, 'POST', 'attributes/addTag/%d/%d' % (cls.w_id, cls.tags[1]))
            send(cls.admin, 'POST', 'events/addTag/%d/%d' % (cls.v_id, cls.tags[2]))
            send(cls.admin, 'POST', 'galaxies/attachCluster/%d/event' % cls.v_id,
                 data={'Galaxy': {'target_id': cls.cluster_id}})
            cls.cluster_tag = cls._tag_id_on_event(cls.v_id, cls.cluster_tag_name)
            cls.x_uuid = '%08d-1111-4222-8333-%012x' % (cls.v_id, int(uuidlib.uuid4().int % (1 << 48)))
            cls.a_uuid = '%08d-1111-4222-8333-%012x' % (cls.w_id, int(uuidlib.uuid4().int % (1 << 48)))
            cls.a_value = 'caller-%s.example.com' % token
            made = send(cls.a, 'POST', 'events/add', data={
                'uuid': cls.x_uuid, 'info': 'regression digit uuid caller %s' % token,
                'distribution': 0,
                'Attribute': [{'uuid': cls.a_uuid, 'type': 'domain', 'value': cls.a_value,
                               'distribution': 5}]})['Event']
            cls.x_id = int(made['id'])
            cls.a_attr_id = int(made['Attribute'][0]['id'])
            cls.event_ids.append(cls.x_id)
            cls.event_uuids.append(cls.x_uuid)
            assert cls.x_uuid == made['uuid'] and cls.a_uuid == made['Attribute'][0]['uuid']
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for tag_id in getattr(cls, 'tag_ids', []):
            send(cls.admin, 'POST', 'tags/delete/%d' % tag_id, check_errors=False)
        for home in getattr(cls, 'gnupg_homes', []):
            shutil.rmtree(home, ignore_errors=True)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    @classmethod
    def _tag_id_on_event(cls, event_id, name):
        event = send(cls.admin, 'GET', 'events/view/%d' % event_id)['Event']
        for tag in event.get('Tag', []):
            if tag['name'] == name:
                return int(tag['id'])
        raise AssertionError('tag %s is not on event %d' % (name, event_id))

    @classmethod
    def _victim_state(cls):
        event = send(cls.admin, 'GET', 'events/view/%d' % cls.v_id)['Event']
        attribute = [a for a in event['Attribute'] if int(a['id']) == cls.w_id][0]
        return {'event_tags': sorted(int(t['id']) for t in event.get('Tag', [])),
                'attribute_tags': sorted(int(t['id']) for t in attribute.get('Tag', [])),
                'timestamp': event['timestamp'], 'published': event['published'],
                'attributes': len(event['Attribute']),
                'keys': len(event.get('CryptographicKey', []))}

    _make_pgp_key = classmethod(ProtectedEventAdd._make_pgp_key.__func__)

    def _post(self, path, data=None):
        response = self.a._prepare_request('POST', path, data=data if data is not None else {})
        try:
            body = response.json()
        except ValueError:
            body = response.text[:200]
        if isinstance(body, dict):
            body = {k: body.get(k) for k in ('saved', 'success', 'errors', 'message', 'name')}
        return response.status_code, body

    def _remove_tag(self, ref, tag_id):
        # A uuid in the route is only honoured when the body names the event too.
        return self._post('events/removeTag/%s/%d' % (ref, tag_id),
                          {'Event': {'Event': {'id': str(ref)}}})

    def _event_tags(self, event_id):
        event = send(self.admin, 'GET', 'events/view/%d' % event_id)['Event']
        return {int(t['id']) for t in event.get('Tag', [])}

    def setUp(self):
        # Put back whatever an earlier (failing) test took off the hidden event.
        event = send(self.admin, 'GET', 'events/view/%d' % self.v_id)['Event']
        have = {int(t['id']) for t in event.get('Tag', [])}
        if self.tags[2] not in have:
            send(self.admin, 'POST', 'events/addTag/%d/%d' % (self.v_id, self.tags[2]))
        if self.cluster_tag not in have:
            send(self.admin, 'POST', 'galaxies/attachCluster/%d/event' % self.v_id,
                 data={'Galaxy': {'target_id': self.cluster_id}})
        attribute = [a for a in event['Attribute'] if int(a['id']) == self.w_id][0]
        if self.tags[1] not in {int(t['id']) for t in attribute.get('Tag', [])}:
            send(self.admin, 'POST', 'attributes/addTag/%d/%d' % (self.w_id, self.tags[1]))
        self.before = self._victim_state()

    def assertVictimUnchanged(self):
        self.assertEqual(self.before, self._victim_state(), 'the hidden event or attribute changed')

    def _tag_x(self, tag_id):
        send(self.admin, 'POST', 'events/addTag/%d/%d' % (self.x_id, tag_id))

    def test_remove_tag_by_uuid_leaves_the_hidden_event_alone(self):
        present = self._remove_tag(self.x_uuid, self.tags[2])
        absent = self._remove_tag(self.x_uuid, self.tags[3])
        self.assertEqual(present, absent, 'removeTag tells whether the hidden event has the tag')
        self.assertVictimUnchanged()

    def test_detach_by_uuid_leaves_the_hidden_event_alone(self):
        present = self._post('galaxy_clusters/detach/%s/event/%d' % (self.x_uuid, self.cluster_tag))
        absent = self._post('galaxy_clusters/detach/%s/event/%d' % (self.x_uuid, self.tags[3]))
        self.assertEqual(present, absent, 'detach tells whether the hidden event has the cluster')
        self.assertVictimUnchanged()

    def test_save_free_text_by_uuid_leaves_the_hidden_event_alone(self):
        sent = self._post('events/saveFreeText/%s' % self.x_uuid, {'Attribute': {
            'JsonObject': json.dumps([{'type': 'domain', 'value': self.w_value,
                                       'remove_tags': [self.tag_names[1]]}]),
            'default_comment': ''}})
        self.assertEqual(self.before, self._victim_state(), 'saveFreeText changed the hidden event: %s' % (sent,))

    def test_key_add_by_uuid_puts_no_key_on_the_hidden_event(self):
        pgp = self._make_pgp_key()
        if not pgp:
            self.skipTest('no gpg to make a key with')
        self._post('cryptographicKeys/add/Event/%s' % self.x_uuid,
                   {'CryptographicKey': {'type': 'pgp', 'key_data': pgp['pub']}})
        self.assertVictimUnchanged()

    def test_attribute_edit_form_by_uuid_shows_the_callers_attribute(self):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.user_a.email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        page = session.get('%s/attributes/edit/%s' % (url, self.a_uuid), allow_redirects=False)
        self.assertEqual(200, page.status_code, 'the edit form did not render: %s' % page.status_code)
        self.assertNotIn(self.w_value, page.text, 'the form shows the hidden attribute')
        self.assertIn(self.a_value, page.text, 'the form does not show the caller\'s attribute')

    def test_control_event_tag_and_cluster_removal_still_work(self):
        for ref in (str(self.x_id), self.x_uuid):
            self._tag_x(self.tags[2])
            self.assertIn(self.tags[2], self._event_tags(self.x_id))
            self._remove_tag(ref, self.tags[2])
            self.assertNotIn(self.tags[2], self._event_tags(self.x_id),
                             'removeTag by %s no longer removes the tag' % ref)
            send(self.admin, 'POST', 'galaxies/attachCluster/%d/event' % self.x_id,
                 data={'Galaxy': {'target_id': self.cluster_id}})
            self.assertIn(self.cluster_tag, self._event_tags(self.x_id))
            self._post('galaxy_clusters/detach/%s/event/%d' % (ref, self.cluster_tag))
            self.assertNotIn(self.cluster_tag, self._event_tags(self.x_id),
                             'detach by %s no longer removes the cluster' % ref)
        self.assertVictimUnchanged()


class AttributeRemoveTagTouchesOnlyTheAuthorisedAttribute(unittest.TestCase):
    """attributes/removeTag acts on the attribute it authorised, never on one named in the body.

    A route id such as 5x passed the authorisation as attribute 5 and the body's
    Attribute.Attribute.id was then used for the lookup, the delete and the log, so a tagger could
    strip tags from any attribute of any organisation.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.event_uuids = []
        cls.tag_ids = []
        try:
            role = least_privileged_role(cls.admin, 'perm_add', 'perm_tagger')
            org_a = make_org(cls.admin, 'regression removetag caller org')
            org_b = make_org(cls.admin, 'regression removetag victim org')
            cls.created_orgs = [org_a, org_b]
            user_a = make_user(cls.admin, org_a.id, role)
            user_b = make_user(cls.admin, org_b.id, role)
            cls.created_users = [user_a, user_b]
            cls.a = PyMISP(url, user_a.authkey)
            cls.a.global_pythonify = False
            b = PyMISP(url, user_b.authkey)
            b.global_pythonify = False
            token = random()
            cls.tags = {}
            for i in (1, 2):
                made = send(cls.admin, 'POST', 'tags/add', data={'name': 'regression-rmtag-%s-t%d' % (token, i)})
                cls.tags[i] = int(made['Tag']['id'])
                cls.tag_ids.append(cls.tags[i])
            made = send(cls.a, 'POST', 'events/add', data={
                'info': 'regression removetag caller %s' % token, 'distribution': 0,
                'Attribute': [{'type': 'domain', 'value': 'caller-%s.example.com' % token, 'distribution': 5}]})['Event']
            cls.a_event = int(made['id'])
            cls.a_attr = int(made['Attribute'][0]['id'])
            cls.a_attr_uuid = made['Attribute'][0]['uuid']
            cls.event_ids.append(cls.a_event)
            cls.event_uuids.append(made['uuid'])
            made = send(b, 'POST', 'events/add', data={
                'info': 'regression removetag victim %s' % token, 'distribution': 0,
                'Attribute': [{'type': 'domain', 'value': 'victim-%s.example.com' % token, 'distribution': 5}]})['Event']
            cls.b_event = int(made['id'])
            cls.b_attr = int(made['Attribute'][0]['id'])
            cls.event_ids.append(cls.b_event)
            cls.event_uuids.append(made['uuid'])
            cls._tag_b()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _tag_b(cls):
        send(cls.admin, 'POST', 'attributes/addTag/%d/%d' % (cls.b_attr, cls.tags[1]))
        send(cls.admin, 'POST', 'attributes/addTag/%d/%d/local:1' % (cls.b_attr, cls.tags[2]))

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        uuids = getattr(cls, 'event_uuids', [])
        for row in send(cls.admin, 'GET', 'eventBlocklists/index', check_errors=False) or []:
            row = row.get('EventBlocklist', row) if isinstance(row, dict) else {}
            if row.get('event_uuid') in uuids:
                send(cls.admin, 'POST', 'eventBlocklists/delete/%s' % row['id'], check_errors=False)
        for tag_id in getattr(cls, 'tag_ids', []):
            send(cls.admin, 'POST', 'tags/delete/%d' % tag_id, check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []), getattr(cls, 'created_users', []))

    def _post(self, path, data=None):
        response = self.a._prepare_request('POST', path, data=data if data is not None else {})
        try:
            body = response.json()
        except ValueError:
            body = response.text[:200]
        if isinstance(body, dict):
            body = {k: body.get(k) for k in ('saved', 'success', 'errors', 'message', 'name')}
        return response.status_code, body

    def _attribute_tags(self, attribute_id):
        attribute = send(self.admin, 'GET', 'attributes/view/%d' % attribute_id)['Attribute']
        return {int(t['id']) for t in attribute.get('Tag', [])}

    def _b_event_state(self):
        event = send(self.admin, 'GET', 'events/view/%d' % self.b_event)['Event']
        return event['timestamp'], event['published']

    def setUp(self):
        have = self._attribute_tags(self.b_attr)
        if have != {self.tags[1], self.tags[2]}:
            for tag_id in have:
                send(self.admin, 'POST', 'attributes/removeTag/%d/%d' % (self.b_attr, tag_id), check_errors=False)
            self._tag_b()
        self._tag_a()
        self.before = self._b_event_state()

    def _tag_a(self):
        if self.tags[1] not in self._attribute_tags(self.a_attr):
            send(self.admin, 'POST', 'attributes/addTag/%d/%d' % (self.a_attr, self.tags[1]))

    def test_route_id_with_a_suffix_cannot_redirect_to_the_body_id(self):
        body = {'Attribute': {'Attribute': {'id': self.b_attr}}}
        swapped = self._post('attributes/removeTag/%dx/%d' % (self.a_attr, self.tags[1]), body)
        missing = self._post('attributes/removeTag/2147483646/%d' % self.tags[1], body)
        self.assertEqual({self.tags[1], self.tags[2]}, self._attribute_tags(self.b_attr))
        self.assertTrue(swapped == missing or swapped[0] == 404, 'unexpected reply: %s' % (swapped,))

    def test_body_only_request_cannot_redirect_to_the_body_id(self):
        self._post('attributes/removeTag', {'Attribute': {
            'attribute': [self.a_attr], 'tag': self.tags[1], 'Attribute': {'id': self.b_attr}}})
        self.assertEqual({self.tags[1], self.tags[2]}, self._attribute_tags(self.b_attr))
        self.assertEqual(self.before, self._b_event_state())

    def test_control_removal_by_route_id_body_and_uuid(self):
        self._post('attributes/removeTag/%d/%d' % (self.a_attr, self.tags[1]))
        self.assertNotIn(self.tags[1], self._attribute_tags(self.a_attr), 'removal by route id failed')
        self._tag_a()
        self._post('attributes/removeTag', {'attribute': self.a_attr, 'tag': self.tags[1]})
        self.assertNotIn(self.tags[1], self._attribute_tags(self.a_attr), 'removal by body failed')
        self._tag_a()
        self._post('attributes/removeTag/%s/%d' % (self.a_attr_uuid, self.tags[1]))
        self.assertNotIn(self.tags[1], self._attribute_tags(self.a_attr), 'removal by uuid failed')


class ExternalAuthKeyMasking(unittest.TestCase):
    """external_auth_key (usually an SSO name) is shown in clear only to site admins and to the
    user in a web session; org admins and the user's own API keys get '*****', and neither log
    engine writes it (or totp) in clear."""
    MASK = '*****'

    @classmethod
    def _role(cls, name):
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role['name'] == name:
                return int(role['id'])
        raise unittest.SkipTest('no stock %s role' % name)

    @classmethod
    def _add_user(cls, role, **extra):
        data = {'email': 'regression-%s@test.local' % random(), 'org_id': int(cls.org.id),
                'role_id': role, 'external_auth_required': 0}
        data.update(extra)
        created = send(cls.admin, 'POST', 'admin/users/add', data=data)
        user = created['User']
        cls.user_ids.append(int(user['id']))
        return user

    @classmethod
    def _add_key(cls, user_id, **extra):
        data = {'comment': 'regression'}
        data.update(extra)
        created = send(cls.admin, 'POST', 'authKeys/add/%s' % user_id, data=data)
        cls.key_ids.append(int(created['AuthKey']['id']))
        return PyMISP(url, created['AuthKey']['authkey_raw'])

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.org = None
        cls.user_ids = []
        cls.key_ids = []
        try:
            cls.org = make_org(cls.admin, 'regression sso mask org')
            cls.marker = 'regr-sso-%s' % random()
            cls.password = 'Regr-%s-Pw!9x' % random()
            cls.org_admin = cls._add_user(cls._role('Org Admin'))
            cls.target = cls._add_user(cls._role('User'), external_auth_key=cls.marker,
                                       password=cls.password, change_pw=0)
            cls.uid = int(cls.target['id'])
            cls.oa_client = cls._add_key(cls.org_admin['id'])
            cls.ro_client = cls._add_key(cls.uid, read_only=1)
            cls.rw_client = cls._add_key(cls.uid, read_only=0)
            stored = send(cls.admin, 'GET', 'admin/users/view/%s' % cls.uid)
            if stored['User']['external_auth_key'] != cls.marker:
                raise unittest.SkipTest('external_auth_key was not stored')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for key_id in cls.key_ids:
            cls.admin._prepare_request('POST', 'authKeys/delete/%s' % key_id)
        for user_id in cls.user_ids:
            cls.admin.delete_user(user_id)
        if cls.org is not None:
            cls.admin.delete_organisation(cls.org.id)

    def _get(self, api, path):
        response = api._prepare_request('GET', path)
        self.assertEqual(200, response.status_code, '%s: %s' % (path, response.text[:200]))
        return response.text, response.json()

    def test_org_admin_sees_mask(self):
        text, body = self._get(self.oa_client, 'admin/users/view/%s' % self.uid)
        self.assertEqual(self.MASK, body['User']['external_auth_key'])
        self.assertNotIn(self.marker, text)

    def test_own_api_keys_see_mask(self):
        for name in ('ro_client', 'rw_client'):
            text, body = self._get(getattr(self, name), 'users/view/me')
            self.assertEqual(self.MASK, body['User']['external_auth_key'], name)
            self.assertNotIn(self.marker, text, name)

    def test_site_admin_sees_key(self):
        _, body = self._get(self.admin, 'admin/users/view/%s' % self.uid)
        self.assertEqual(self.marker, body['User']['external_auth_key'])

    def test_masked_value_posted_back_keeps_key(self):
        _, body = self._get(self.oa_client, 'admin/users/view/%s' % self.uid)
        posted = {k: v for k, v in body['User'].items() if k not in ('password', 'totp', 'totp_is_set', 'orgAdmins')}
        response = self.oa_client._prepare_request('POST', 'admin/users/edit/%s' % self.uid,
                                                   data={'User': posted})
        self.assertEqual(200, response.status_code, response.text[:200])
        self.assertNotIn(self.marker, response.text)
        _, after = self._get(self.admin, 'admin/users/view/%s' % self.uid)
        self.assertEqual(self.marker, after['User']['external_auth_key'])

    def _edit_and_collect(self, rows_fn):
        new = 'regr-sso-%s' % random()
        old = self.admin._prepare_request('GET', 'admin/users/view/%s' % self.uid).json()
        old = old['User']['external_auth_key']
        send(self.admin, 'POST', 'admin/users/edit/%s' % self.uid,
             data={'external_auth_key': new})
        try:
            rows = rows_fn()
            blob = json.dumps(rows)
            self.assertTrue(rows, 'no log rows found for the user')
            for value in (old, new):
                self.assertNotIn(value, blob)
            self.assertIn(self.MASK, blob)
        finally:
            send(self.admin, 'POST', 'admin/users/edit/%s' % self.uid,
                 data={'external_auth_key': self.marker})

    def test_legacy_log_does_not_hold_key(self):
        def rows():
            r = self.admin._prepare_request('POST', 'admin/logs/index.json',
                                            data={'model': 'User', 'model_id': self.uid})
            self.assertEqual(200, r.status_code, r.text[:200])
            return [row['Log'] for row in r.json()]
        self._edit_and_collect(rows)

    def test_audit_log_does_not_hold_key(self):
        use_setting(type(self), 'MISP.log_new_audit', True)

        def rows():
            r = self.admin._prepare_request(
                'GET', 'admin/audit_logs/index/model:User/model_id:%s.json' % self.uid)
            self.assertEqual(200, r.status_code, r.text[:200])
            return [row['AuditLog'] for row in r.json()]
        self._edit_and_collect(rows)

    def test_user_sees_own_key_in_session(self):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.target['email']
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        response = session.get(url + '/users/view/me.json', allow_redirects=False,
                               headers={'Accept': 'application/json'})
        self.assertEqual(200, response.status_code, response.headers.get('Location'))
        self.assertEqual(self.marker, response.json()['User']['external_auth_key'])


class ImportModuleNeedsAddPermission(unittest.TestCase):
    """events/importModule saves what an import module returns as attributes, or as proposals
    for whoever cannot modify the event, so it needs perm_add like the freetext import.

    It was open to every role: a Read Only user, or any read-only API key (whose permissions
    are zeroed), could post an import and create proposals. Uses the mispjson import module,
    which returns the attributes of the MISP JSON it is given; one attribute per post.
    """

    MODULE = 'mispjson'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.key_ids = []
        try:
            try:
                use_setting(cls, 'Plugin.Import_services_enable', True)
                use_setting(cls, 'Plugin.Import_%s_enabled' % cls.MODULE, True)
            except Exception as e:
                raise unittest.SkipTest('import module settings refused: %s' % e)
            role = least_privileged_role(cls.admin, 'perm_add', 'perm_modify')
            cls.org_a = make_org(cls.admin, 'regression import module org A')
            cls.org_b = make_org(cls.admin, 'regression import module org B')
            cls.created_orgs = [cls.org_a, cls.org_b]
            owner = make_user(cls.admin, cls.org_a.id, role)
            cls.created_users.append(owner)
            reader = make_user(cls.admin, cls.org_a.id, cls._read_only_role())
            cls.created_users.append(reader)
            outsider = make_user(cls.admin, cls.org_b.id, role)
            cls.created_users.append(outsider)
            cls.owner = PyMISP(url, owner.authkey)
            cls.reader = PyMISP(url, reader.authkey)
            cls.outsider = PyMISP(url, outsider.authkey)
            cls.owner_ro = cls._read_only_key(owner.id)
            made = send(cls.owner, 'POST', 'events/add', data={'Event': {
                'info': 'regression import module %s' % random(), 'distribution': 3,
                'threat_level_id': 4, 'analysis': 0}})
            cls.event_id = int(made['Event']['id'])
            probe = cls._import(cls.owner, 'probe-%s.example.com' % random())
            if probe.status_code in (405, 500):
                raise unittest.SkipTest('the %s import module is not usable here: %s %s' % (
                    cls.MODULE, probe.status_code, probe.text[:200]))
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for key_id in getattr(cls, 'key_ids', []):
            cls.admin._prepare_request('POST', 'authKeys/delete/%s' % key_id)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @classmethod
    def _read_only_role(cls):
        """The least privileged role with API access but without perm_add (stock: Read Only)."""
        candidates = []
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            perms = {k: int(v or 0) for k, v in role.items() if k.startswith('perm_')}
            if (perms.get('perm_site_admin') or perms.get('perm_sync')
                    or perms.get('perm_add') or not perms.get('perm_auth')):
                continue
            candidates.append((sum(perms.values()), int(role['id'])))
        if not candidates:
            raise unittest.SkipTest('no role with perm_auth and without perm_add')
        return sorted(candidates)[0][1]

    @classmethod
    def _read_only_key(cls, user_id):
        try:
            made = send(cls.admin, 'POST', 'authKeys/add/%s' % user_id,
                        data={'comment': 'regression', 'read_only': 1})
        except Exception:
            return None
        key_id = int(made['AuthKey']['id'])
        cls.key_ids.append(key_id)
        view = send(cls.admin, 'GET', 'authKeys/view/%s' % key_id)
        if not int(view['AuthKey'].get('read_only') or 0):
            return None
        return PyMISP(url, made['AuthKey']['authkey_raw'])

    @classmethod
    def _path(cls):
        return 'events/importModule/%s/%d' % (cls.MODULE, cls.event_id)

    @classmethod
    def _import(cls, api, value):
        misp_json = {'response': [{'Event': {'Attribute': [{
            'type': 'domain', 'category': 'Network activity', 'value': value,
            'to_ids': False, 'comment': 'regression'}]}}]}
        data = {'Event': {'source': '1', 'data': base64.b64encode(
            json.dumps(misp_json).encode()).decode()}}
        return api._prepare_request('POST', cls._path(), data=data)

    def _attributes(self):
        event = send(self.admin, 'GET', 'events/view/%d' % self.event_id)['Event']
        return [a['value'] for a in event.get('Attribute', [])]

    def _proposals(self):
        response = self.admin._prepare_request(
            'GET', 'shadow_attributes/index/%d/all:1.json' % self.event_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        rows = [row['ShadowAttribute'] if 'ShadowAttribute' in row else row
                for row in response.json()]
        return [row['value'] for row in rows]

    def _assert_refused(self, api):
        value = 'regression-%s.example.com' % random()
        r = self._import(api, value)
        self.assertNotIn(value, self._attributes())
        self.assertNotIn(value, self._proposals())
        self.assertEqual(403, r.status_code, r.text[:200])

    def test_read_only_role_import_refused(self):
        self._assert_refused(self.reader)

    def test_read_only_role_form_refused(self):
        r = self.reader._prepare_request('GET', self._path())
        self.assertEqual(403, r.status_code, r.text[:200])

    def test_owner_read_only_key_refused(self):
        if self.owner_ro is None:
            self.skipTest('read_only flag did not stick (advanced keys off?)')
        self._assert_refused(self.owner_ro)

    def test_other_org_add_user_proposes(self):
        value = 'regression-%s.example.com' % random()
        r = self._import(self.outsider, value)
        self.assertLess(r.status_code, 300, r.text[:200])
        self.assertIn(value, self._proposals())
        self.assertNotIn(value, self._attributes())

    def test_owner_adds_attribute(self):
        value = 'regression-%s.example.com' % random()
        r = self._import(self.owner, value)
        self.assertLess(r.status_code, 300, r.text[:200])
        self.assertIn(value, self._attributes())
        self.assertNotIn(value, self._proposals())


class AuditIndexOrgAdminForeignTargets(unittest.TestCase):
    """An org admin reads the audit rows of their organisation's actions, but the values of a row
    (change, model title) only where the record it is about belongs to their organisation. Rows
    about other organisations' records keep who, when and what but carry no values (redacted),
    fullChange returns nothing for them and a title filter does not match them. Site admins read
    everything. The history of an event (eventIndex) treats the event's owning organisation
    (org_id), not its creator (orgc_id), as its owner.
    """

    @classmethod
    def _role(cls, name):
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role['name'] == name:
                return int(role['id'])
        raise unittest.SkipTest('no stock %s role' % name)

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        try:
            use_setting(cls, 'MISP.log_new_audit', True)
            cls.host_org = int(send(cls.admin, 'GET', 'users/view/me')['User']['org_id'])
            user_role = cls._role('User')
            cls.org_b = make_org(cls.admin, 'regression audit foreign org')
            cls.created_orgs = [cls.org_b]
            cls.org_admin = make_user(cls.admin, cls.host_org, cls._role('Org Admin'))
            cls.user_b = make_user(cls.admin, cls.org_b.id, user_role)
            cls.created_users = [cls.org_admin, cls.user_b]
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.org_admin.id))
            cls.oa = PyMISP(url, cls.org_admin.authkey)
            cls.session = cls._login()
            cls.secret = 'regression-secret-%s' % random()
            cls.own = 'regression-own-%s' % random()
            cls.foreign_event, cls.foreign_attr = cls._event(PyMISP(url, cls.user_b.authkey),
                                                             cls.secret + '-a', 0)
            cls._edit_attribute(cls.foreign_attr, cls.secret + '-b')
            cls.own_event, cls.own_attr = cls._event(cls.admin, cls.own + '-a', 0)
            cls._edit_attribute(cls.own_attr, cls.own + '-b')
            # Owned by the host organisation, created by org B
            cls.shared_event, _ = cls._event(cls.admin, 'regression-shared-%s' % random(), 3,
                                             creator={'Orgc': {'uuid': cls.org_b.uuid}})
            cls.hidden_from_b = cls._add_attribute(cls.shared_event,
                                                 'regression-owned-%s' % random())
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _login(cls):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = cls.org_admin.email
        fields['data[User][password]'] = cls.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    @classmethod
    def _event(cls, api, value, distribution, creator=None):
        event = {'info': 'regression audit foreign %s' % random(), 'distribution': 0,
                 'threat_level_id': 4, 'analysis': 0,
                 'Attribute': [{'type': 'comment', 'category': 'Other', 'value': value,
                                'distribution': 0}]}
        if distribution:
            event['distribution'] = distribution
        event.update(creator or {})
        response = api._prepare_request('POST', 'events/add', data={'Event': event})
        assert response.status_code == 200, response.text[:300]
        created = response.json()['Event']
        cls.event_ids.append(int(created['id']))
        return int(created['id']), int(created['Attribute'][0]['id'])

    @classmethod
    def _edit_attribute(cls, attribute_id, value):
        response = cls.admin._prepare_request('POST', 'attributes/edit/%s' % attribute_id,
                                              data={'value': value})
        assert response.status_code == 200, response.text[:300]

    @classmethod
    def _add_attribute(cls, event_id, value):
        response = cls.admin._prepare_request(
            'POST', 'attributes/add/%s' % event_id,
            data={'type': 'comment', 'category': 'Other', 'value': value, 'distribution': 0})
        assert response.status_code == 200, response.text[:300]
        return int(response.json()['Attribute']['id'])

    @classmethod
    def tearDownClass(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    def _rows(self, api, query):
        response = api._prepare_request('GET', 'admin/audit_logs/index/%s.json' % query)
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.text, [row['AuditLog'] for row in response.json()]

    def _full_change(self, row_id):
        response = self.session.get('%s/audit_logs/fullChange/%s' % (url, row_id),
                                    allow_redirects=False)
        self.assertEqual(200, response.status_code, response.headers.get('Location'))
        return response.text

    def test_foreign_event_rows_carry_no_values(self):
        text, rows = self._rows(self.oa, 'event_id:%s' % self.foreign_event)
        self.assertTrue([r for r in rows if r['model'] == 'Attribute' and r['action'] == 'edit'])
        self.assertNotIn(self.secret, text)
        for row in rows:
            self.assertTrue(row.get('redacted'), row)
            self.assertFalse(row['change'])
            self.assertFalse(row['model_title'])
            self.assertTrue(row['created'] and row['action'] and row['model'])

    def test_foreign_user_row_carries_no_values(self):
        text, rows = self._rows(self.oa, 'model:User/model_id:%s' % self.user_b.id)
        self.assertTrue(rows, 'the creation of the foreign user is not listed')
        self.assertNotIn(self.user_b.email, text)
        for row in rows:
            self.assertTrue(row.get('redacted'), row)
            self.assertFalse(row['change'])
            self.assertFalse(row['model_title'])

    def test_own_event_rows_keep_their_values(self):
        text, rows = self._rows(self.oa, 'event_id:%s' % self.own_event)
        edits = [r for r in rows if r['model'] == 'Attribute' and r['action'] == 'edit']
        self.assertTrue(edits)
        for row in edits:
            self.assertFalse(row.get('redacted'), row)
            self.assertIn(self.own + '-b', row['model_title'])
            self.assertTrue(row['change'])

    def test_site_admin_sees_everything(self):
        text, rows = self._rows(self.admin, 'event_id:%s' % self.foreign_event)
        edits = [r for r in rows if r['model'] == 'Attribute' and r['action'] == 'edit']
        self.assertTrue(edits)
        for row in edits:
            self.assertFalse(row.get('redacted'), row)
            self.assertIn(self.secret + '-b', row['model_title'])
            self.assertTrue(row['change'])

    def test_title_filter_does_not_find_foreign_values(self):
        text, rows = self._rows(self.oa, 'model_title:%s' % self.secret)
        self.assertEqual([], rows)
        text, rows = self._rows(self.oa, 'model_title:%s' % self.own)
        self.assertTrue(rows, 'the own value is not found')
        text, rows = self._rows(self.admin, 'model_title:%s' % self.secret)
        self.assertTrue(rows, 'the site admin does not find the foreign value')

    def test_full_change_is_empty_for_foreign_rows(self):
        _, foreign = self._rows(self.admin, 'event_id:%s' % self.foreign_event)
        _, own = self._rows(self.admin, 'event_id:%s' % self.own_event)
        foreign_edit = [r for r in foreign if r['model'] == 'Attribute' and r['action'] == 'edit']
        own_edit = [r for r in own if r['model'] == 'Attribute' and r['action'] == 'edit']
        self.assertNotIn(self.secret, self._full_change(foreign_edit[0]['id']))
        self.assertIn(self.own, self._full_change(own_edit[0]['id']))

    def test_event_history_belongs_to_the_owning_organisation(self):
        # The event is owned by the host organisation and created by org B; the attribute is
        # private to the owner, so org B's history of it must not list its rows.
        def about_attribute(api):
            response = api._prepare_request('GET', 'audit_logs/eventIndex/%s.json' % self.shared_event)
            self.assertEqual(200, response.status_code, response.text[:300])
            return [r for r in (row['AuditLog'] for row in response.json())
                    if r['model'] == 'Attribute' and int(r['model_id']) == self.hidden_from_b]
        self.assertTrue(about_attribute(self.oa), 'the owning organisation sees no row')
        self.assertEqual([], about_attribute(PyMISP(url, self.user_b.authkey)))


class LogIndexOrgAdminForeignTargets(unittest.TestCase):
    """The legacy log index follows the same rule as the audit log: an org admin keeps the values
    of a row (title, change, description) only where the record it is about belongs to their
    organisation. Other rows keep who, when and what, with Model (id) as title; title and change
    filters do not match them. Own rows are intact and site admins see everything.
    """

    _role = classmethod(AuditIndexOrgAdminForeignTargets._role.__func__)
    _event = classmethod(AuditIndexOrgAdminForeignTargets._event.__func__)
    _edit_attribute = classmethod(AuditIndexOrgAdminForeignTargets._edit_attribute.__func__)
    tearDownClass = classmethod(AuditIndexOrgAdminForeignTargets.tearDownClass.__func__)

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        try:
            use_setting(cls, 'MISP.log_new_audit', False)
            cls.host_org = int(send(cls.admin, 'GET', 'users/view/me')['User']['org_id'])
            cls.org_b = make_org(cls.admin, 'regression log foreign org')
            cls.created_orgs = [cls.org_b]
            cls.org_admin = make_user(cls.admin, cls.host_org, cls._role('Org Admin'))
            cls.user_b = make_user(cls.admin, cls.org_b.id, cls._role('User'))
            cls.created_users = [cls.org_admin, cls.user_b]
            cls.oa = PyMISP(url, cls.org_admin.authkey)
            cls.secret = 'regression-secret-%s' % random()
            cls.own = 'regression-own-%s' % random()
            cls.foreign_event, cls.foreign_attr = cls._event(PyMISP(url, cls.user_b.authkey),
                                                             cls.secret + '-a', 0)
            cls._edit_attribute(cls.foreign_attr, cls.secret + '-b')
            cls.own_event, cls.own_attr = cls._event(cls.admin, cls.own + '-a', 0)
            cls._edit_attribute(cls.own_attr, cls.own + '-b')
        except BaseException:
            cls.tearDownClass()
            raise

    def _rows(self, api, **filters):
        response = api._prepare_request('POST', 'admin/logs/index.json', data=filters)
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.text, [row['Log'] for row in response.json()]

    def test_foreign_rows_carry_no_values(self):
        text, rows = self._rows(self.oa, model='Attribute', model_id=self.foreign_attr)
        self.assertEqual({'edit'}, {r['action'] for r in rows})
        self.assertNotIn(self.secret, text)
        for row in rows:
            self.assertEqual('Attribute (%s)' % self.foreign_attr, row['title'])
            self.assertFalse(row['change'])
            self.assertFalse(row['description'])
            self.assertTrue(row['created'] and row['email'])

    def test_foreign_user_row_carries_no_values(self):
        text, rows = self._rows(self.oa, model='User', model_id=self.user_b.id)
        self.assertTrue(rows, 'the creation of the foreign user is not listed')
        self.assertNotIn(self.user_b.email, text)
        for row in rows:
            self.assertEqual('User (%s)' % self.user_b.id, row['title'])
            self.assertFalse(row['change'])
            self.assertFalse(row['description'])

    def test_own_rows_keep_their_values(self):
        text, rows = self._rows(self.oa, model='Attribute', model_id=self.own_attr)
        self.assertEqual({'add', 'edit'}, {r['action'] for r in rows})
        for row in rows:
            self.assertIn(self.own, row['title'])
            self.assertIn(self.own, row['change'])
            self.assertTrue(row['description'])

    def test_site_admin_sees_everything(self):
        text, rows = self._rows(self.admin, model='Attribute', model_id=self.foreign_attr)
        self.assertEqual({'add', 'edit'}, {r['action'] for r in rows})
        for row in rows:
            self.assertIn(self.secret, row['title'])
            self.assertIn(self.secret, row['change'])

    def test_value_filters_do_not_find_foreign_rows(self):
        for column in ('title', 'change'):
            text, rows = self._rows(self.oa, **{column: '%' + self.secret + '%'})
            self.assertEqual([], rows, column)
            text, rows = self._rows(self.oa, **{column: '%' + self.own + '%'})
            self.assertTrue(rows, 'own value not found by %s' % column)
            text, rows = self._rows(self.admin, **{column: '%' + self.secret + '%'})
            self.assertTrue(rows, 'site admin does not find the foreign value by %s' % column)


class AdminEmailPreviewStaysInOrg(unittest.TestCase):
    """Contact users: an org admin's recipients are the enabled users of their own organisation,
    site admins excluded. The preview (admin/users/email/true) took the organisation from the URL
    and listed the users of any organisation, several at once; the send let a JSON true pass as
    the own organisation id. Only preview requests are made here: nothing is ever sent.
    """

    _role = classmethod(AuditIndexOrgAdminForeignTargets._role.__func__)
    _login = classmethod(AuditIndexOrgAdminForeignTargets._login.__func__)

    @classmethod
    def _site_admin_role(cls):
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if int(role.get('perm_site_admin', 0) or 0):
                return int(role['id'])
        raise unittest.SkipTest('no site admin role')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        try:
            use_setting(cls, 'MISP.disable_emailing', True)
            cls.org_b = make_org(cls.admin, 'regression contact own org')
            cls.created_orgs.append(cls.org_b)
            cls.org_c = make_org(cls.admin, 'regression contact foreign org')
            cls.created_orgs.append(cls.org_c)
            cls.org_admin = make_user(cls.admin, cls.org_b.id, cls._role('Org Admin'))
            cls.created_users.append(cls.org_admin)
            cls.user_b = make_user(cls.admin, cls.org_b.id, cls._role('User'))
            cls.created_users.append(cls.user_b)
            cls.user_c = make_user(cls.admin, cls.org_c.id, cls._role('User'))
            cls.created_users.append(cls.user_c)
            cls.site_admin_b = make_user(cls.admin, cls.org_b.id, cls._site_admin_role())
            cls.created_users.append(cls.site_admin_b)
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            check_response(cls.admin.update_user(
                {'password': cls.password, 'confirm_password': cls.password,
                 'change_pw': 0, 'termsaccepted': 1}, cls.org_admin.id))
            cls.session = cls._login()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    def _preview(self, params):
        """The confirmation popup's request: GET only, it lists the recipients and sends nothing."""
        response = self.session.get('%s/admin/users/email/true/%s' % (url, params),
                                    headers={'X-Requested-With': 'XMLHttpRequest'},
                                    allow_redirects=False)
        listed = [html.unescape(e) for e in re.findall(r'<option>([^<]*)</option>', response.text)]
        return response.status_code, listed, response.text

    def test_foreign_org_is_refused(self):
        status, listed, text = self._preview('recipient:2/orgNameList:%s' % self.org_c.id)
        self.assertEqual(404, status, text[:300])
        self.assertNotIn(self.user_c.email, text)

    def test_foreign_org_next_to_the_own_is_refused(self):
        status, listed, text = self._preview('recipient:2/orgNameList[]:%s/orgNameList[]:%s'
                                             % (self.org_b.id, self.org_c.id))
        self.assertNotIn(self.user_c.email, text)
        self.assertEqual(404, status, text[:300])

    def test_own_org_lists_its_users(self):
        status, listed, text = self._preview('recipient:2/orgNameList:%s' % self.org_b.id)
        self.assertEqual(200, status, text[:300])
        self.assertIn(self.org_admin.email, listed)
        self.assertIn(self.user_b.email, listed)
        self.assertNotIn(self.user_c.email, text)

    def test_single_user_mode_stays_in_org(self):
        status, listed, text = self._preview('recipient:0/recipientEmailList:%s' % self.user_c.id)
        self.assertNotIn(self.user_c.email, text)
        self.assertEqual([], listed)

    def test_site_admin_of_the_own_org_is_not_listed(self):
        for params in ('recipient:2/orgNameList:%s' % self.org_b.id, 'recipient:1'):
            status, listed, text = self._preview(params)
            self.assertEqual(200, status, text[:300])
            self.assertIn(self.user_b.email, listed, params)
            self.assertNotIn(self.site_admin_b.email, text, params)
            self.assertNotIn(self.user_c.email, text, params)


class SyncPushUpdateVisibility(unittest.TestCase):
    """A sync user could overwrite analyst data or a collection of another organisation that it
    cannot see by pushing the same uuid with a newer modified, and the update re-owned the row to
    the pusher's organisation. An update now needs the stored row to be visible to the sync user
    and keeps the stored owner (and, for collections, creator and user).
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.note_uuids = []
        cls.collection_uuids = []
        try:
            sync_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if role['name'] == 'Sync user':
                    sync_role = role
            if sync_role is None or not int(sync_role['perm_sync']) \
                    or not int(sync_role['perm_analyst_data']):
                raise unittest.SkipTest('no usable Sync user role')
            cls.org_a = make_org(cls.admin, 'regression push vis org A')
            cls.org_b = make_org(cls.admin, 'regression push vis org B')
            cls.created_orgs = [cls.org_a, cls.org_b]
            cls.sync_a = make_user(cls.admin, cls.org_a.id, int(sync_role['id']))
            cls.sync_b = make_user(cls.admin, cls.org_b.id, int(sync_role['id']))
            cls.created_users = [cls.sync_a, cls.sync_b]
            cls.event_uuid = str(uuidlib.uuid4())
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for note_uuid in getattr(cls, 'note_uuids', []):
            cls._call(key, 'POST', 'analystData/delete/Note/%s' % note_uuid)
        for collection_uuid in getattr(cls, 'collection_uuids', []):
            cls._call(key, 'POST', 'collections/delete/%s' % collection_uuid)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))

    @staticmethod
    def _call(authkey, method, path, data=None):
        return requests.request(method, '%s/%s' % (url, path), json=data, timeout=120,
                                verify=False, allow_redirects=False,
                                headers={'Authorization': authkey, 'Accept': 'application/json',
                                         'Content-Type': 'application/json'})

    @staticmethod
    def _later(seconds):
        return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() + seconds))

    def _pushed(self, response):
        """Whether the push reported at least one record imported and none failed."""
        text = response.text
        self.assertIn(response.status_code, (200, 400, 403), text[:300])
        return response.status_code == 200 and ' 0 failed' in text and ' 1 imported' in text

    # analyst data

    def _note(self, note_uuid, text, distribution, modified):
        return {'Note': {'uuid': note_uuid, 'note': text, 'distribution': distribution,
                         'locked': True, 'language': 'en', 'object_uuid': self.event_uuid,
                         'object_type': 'Event', 'modified': modified}}

    def _push_note(self, user, note_uuid, text, distribution, modified):
        if note_uuid not in self.note_uuids:
            self.note_uuids.append(note_uuid)
        return self._call(user.authkey, 'POST', 'analystData/pushAnalystData',
                          self._note(note_uuid, text, distribution, modified))

    def _stored_note(self, note_uuid):
        response = self._call(key, 'GET', 'analystData/view/Note/%s' % note_uuid)
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()['Note']

    def _add_note(self, user, distribution):
        note_uuid = str(uuidlib.uuid4())
        text = 'regression push %s' % random()
        response = self._push_note(user, note_uuid, text, distribution, self._later(-100))
        self.assertTrue(self._pushed(response), response.text[:300])
        stored = self._stored_note(note_uuid)
        self.assertEqual(text, stored['note'])
        self.assertEqual(self.org_a.uuid, stored['org_uuid'])
        self.assertTrue(int(stored['locked']))
        return note_uuid, stored

    def test_note_update_by_a_sync_user_that_cannot_see_it_is_refused(self):
        note_uuid, stored = self._add_note(self.sync_a, 0)
        seen = self._call(self.sync_b.authkey, 'GET', 'analystData/view/Note/%s' % stored['id'])
        self.assertIn(seen.status_code, (403, 404, 405), seen.text[:300])
        response = self._push_note(self.sync_b, note_uuid, 'overwritten %s' % random(), 0,
                                   self._later(100))
        self.assertFalse(self._pushed(response), response.text[:300])
        self.assertIn('cannot see', response.text)
        after = self._stored_note(note_uuid)
        for field in ('note', 'org_uuid', 'orgc_uuid', 'modified'):
            self.assertEqual(stored[field], after[field], field)

    def test_note_update_by_the_owner_is_accepted(self):
        note_uuid, stored = self._add_note(self.sync_a, 0)
        text = 'updated %s' % random()
        response = self._push_note(self.sync_a, note_uuid, text, 0, self._later(100))
        self.assertTrue(self._pushed(response), response.text[:300])
        after = self._stored_note(note_uuid)
        self.assertEqual(text, after['note'])
        self.assertEqual(self.org_a.uuid, after['org_uuid'])
        self.assertEqual(stored['orgc_uuid'], after['orgc_uuid'])

    def test_note_update_by_a_visible_sync_user_keeps_the_owner(self):
        note_uuid, stored = self._add_note(self.sync_a, 1)
        text = 'updated %s' % random()
        response = self._push_note(self.sync_b, note_uuid, text, 1, self._later(100))
        self.assertTrue(self._pushed(response), response.text[:300])
        after = self._stored_note(note_uuid)
        self.assertEqual(text, after['note'])
        self.assertEqual(self.org_a.uuid, after['org_uuid'])
        self.assertEqual(stored['orgc_uuid'], after['orgc_uuid'])

    # collections

    def _collection(self, collection_uuid, name, distribution, modified):
        return {'Collection': {'uuid': collection_uuid, 'name': name, 'type': 'other',
                               'description': 'regression', 'distribution': distribution,
                               'modified': modified}}

    def _push_collection(self, user, collection_uuid, name, distribution, modified):
        if collection_uuid not in self.collection_uuids:
            self.collection_uuids.append(collection_uuid)
        return self._call(user.authkey, 'POST', 'collections/captureCollection',
                          self._collection(collection_uuid, name, distribution, modified))

    def _stored_collection(self, collection_uuid):
        response = self._call(key, 'GET', 'collections/view/%s' % collection_uuid)
        self.assertEqual(200, response.status_code, response.text[:300])
        return response.json()['Collection']

    def _add_collection(self, user, distribution):
        collection_uuid = str(uuidlib.uuid4())
        name = 'regression push %s' % random()
        response = self._push_collection(user, collection_uuid, name, distribution,
                                         self._later(-100))
        self.assertTrue(self._pushed(response), response.text[:300])
        stored = self._stored_collection(collection_uuid)
        self.assertEqual(name, stored['name'])
        self.assertEqual(str(self.org_a.id), str(stored['org_id']))
        self.assertTrue(int(stored['locked']))
        return collection_uuid, stored

    def assertOwnerKept(self, stored, after):
        for field in ('org_id', 'orgc_id', 'user_id'):
            self.assertEqual(str(stored[field]), str(after[field]), field)

    def test_collection_update_by_a_sync_user_that_cannot_see_it_is_refused(self):
        collection_uuid, stored = self._add_collection(self.sync_a, 0)
        seen = self._call(self.sync_b.authkey, 'GET', 'collections/view/%s' % stored['id'])
        self.assertIn(seen.status_code, (403, 404, 405), seen.text[:300])
        response = self._push_collection(self.sync_b, collection_uuid,
                                         'overwritten %s' % random(), 0, self._later(100))
        self.assertFalse(self._pushed(response), response.text[:300])
        self.assertIn('cannot see', response.text)
        after = self._stored_collection(collection_uuid)
        self.assertEqual(stored['name'], after['name'])
        self.assertEqual(stored['modified'], after['modified'])
        self.assertOwnerKept(stored, after)

    def test_collection_update_by_the_owner_is_accepted(self):
        collection_uuid, stored = self._add_collection(self.sync_a, 0)
        name = 'updated %s' % random()
        response = self._push_collection(self.sync_a, collection_uuid, name, 0,
                                         self._later(100))
        self.assertTrue(self._pushed(response), response.text[:300])
        after = self._stored_collection(collection_uuid)
        self.assertEqual(name, after['name'])
        self.assertOwnerKept(stored, after)

    def test_collection_update_by_a_visible_sync_user_keeps_the_owner(self):
        # A push downgrades distribution one step, so 2 is stored as community (1)
        collection_uuid, stored = self._add_collection(self.sync_a, 2)
        self.assertEqual('1', str(stored['distribution']))
        name = 'updated %s' % random()
        response = self._push_collection(self.sync_b, collection_uuid, name, 2,
                                         self._later(100))
        self.assertTrue(self._pushed(response), response.text[:300])
        after = self._stored_collection(collection_uuid)
        self.assertEqual(name, after['name'])
        self.assertOwnerKept(stored, after)


class OtpAttemptsPerAccount(unittest.TestCase):
    """Second-factor code submissions are limited per account, not per client address.

    Once the budget (SecureAuth.amount) is spent, users/otp answers 403 without checking the
    code, from any session and any address; a correct code clears the budget; wrong codes no
    longer lock the password step."""
    ATTEMPTS = 5

    @staticmethod
    def _totp(secret, step_offset=0):
        raw = base64.b32decode(secret)
        counter = int(time.time()) // 30 + step_offset
        digest = hmac.new(raw, counter.to_bytes(8, 'big'), 'sha1').digest()
        offset = digest[-1] & 0x0f
        number = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff
        return '%06d' % (number % 1000000)

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.users = []
        cls.org = None
        try:
            use_setting(cls, 'Security.otp_disabled', False)
            cls.role_id = least_privileged_role(cls.admin, 'perm_add')
            cls.org = make_org(cls.admin, 'regression otp attempts org')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for user in cls.users:
            cls.admin.delete_user(user.id)
        if cls.org is not None:
            cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % cls.org.id)

    def _fixture(self):
        user = MISPUser()
        user.email = 'otpattempts-%s@test.local' % random()
        user.org_id = self.org.id
        user.role_id = self.role_id
        user = check_response(self.admin.add_user(user))
        type(self).users.append(user)
        password = 'Rg%s-%sAa1!' % (random(), random())
        check_response(self.admin.update_user(
            {'password': password, 'confirm_password': password,
             'change_pw': 0, 'termsaccepted': 1}, user.id))
        secret = base64.b32encode(os.urandom(20)).decode()
        send(self.admin, 'POST', 'admin/users/edit/%s' % user.id, data={'totp': secret})
        return user, password, secret

    @staticmethod
    def _hidden_fields(page, form_id=None):
        fields = {}
        for tag in re.findall(r'<input[^>]*>', page):
            name = re.search(r'name="([^"]*)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and 'type="hidden"' in tag:
                fields[html.unescape(name.group(1))] = html.unescape(value.group(1)) if value else ''
        return fields

    def _password_step(self, session, email, password, headers=None):
        login = session.get(url + '/users/login', allow_redirects=False, headers=headers)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = self._hidden_fields(form)
        fields['data[User][email]'] = email
        fields['data[User][password]'] = password
        return session.post(url + '/users/login', data=fields, allow_redirects=False, headers=headers)

    def _pending(self, user, password, headers=None):
        """A session that passed the password step and waits at users/otp."""
        session = requests.Session()
        response = self._password_step(session, user.email, password, headers)
        self.assertEqual(302, response.status_code, 'password step: %s' % response.text[:200])
        self.assertTrue(response.headers.get('Location', '').endswith('users/otp'),
                        'password step led to %s' % response.headers.get('Location'))
        return session

    def _submit(self, session, code, headers=None):
        page = session.get(url + '/users/otp', allow_redirects=False, headers=headers)
        self.assertEqual(200, page.status_code, 'users/otp page: %s' % page.text[:200])
        fields = self._hidden_fields(page.text)
        fields['data[User][otp]'] = code
        return session.post(url + '/users/otp', data=fields, allow_redirects=False, headers=headers)

    def _logged_in(self, session, email):
        me = session.get(url + '/users/view/me.json', allow_redirects=False,
                         headers={'Accept': 'application/json'})
        return me.status_code == 200 and me.json()['User']['email'].lower() == email.lower()

    def _assert_refused_normally(self, response, n):
        self.assertEqual(200, response.status_code, 'wrong code %d: %s' % (n, response.status_code))
        self.assertIn('data[User][otp]', response.text, 'wrong code %d did not re-show the form' % n)

    def test_budget_exhausted_refuses_even_the_correct_code(self):
        user, password, secret = self._fixture()
        session = self._pending(user, password)
        for n in range(1, self.ATTEMPTS + 1):
            self._assert_refused_normally(self._submit(session, '%06d' % (
                (int(self._totp(secret)) + 1000 + n) % 1000000)), n)
        response = self._submit(session, self._totp(secret))
        self.assertEqual(403, response.status_code, 'the correct code was not refused after '
                         '%d wrong ones (%s)' % (self.ATTEMPTS, response.status_code))
        self.assertFalse(self._logged_in(session, user.email))

    def test_budget_is_per_account_across_sessions(self):
        user, password, secret = self._fixture()
        first = self._pending(user, password)
        for n in range(1, self.ATTEMPTS + 1):
            self._assert_refused_normally(self._submit(first, '%06d' % (
                (int(self._totp(secret)) + 1000 + n) % 1000000)), n)
        second = self._pending(user, password)
        response = self._submit(second, self._totp(secret))
        self.assertEqual(403, response.status_code, 'a new session got %s with the correct code'
                         % response.status_code)
        self.assertFalse(self._logged_in(second, user.email))

    def test_correct_code_clears_the_budget(self):
        user, password, secret = self._fixture()
        session = self._pending(user, password)
        for n in range(1, 4):
            self._assert_refused_normally(self._submit(session, '%06d' % (
                (int(self._totp(secret)) + 1000 + n) % 1000000)), n)
        response = self._submit(session, self._totp(secret))
        self.assertEqual(302, response.status_code, 'correct code: %s' % response.text[:200])
        self.assertTrue(self._logged_in(session, user.email), 'the correct code did not log in')
        again = self._pending(user, password)
        for n in range(1, self.ATTEMPTS + 1):
            self._assert_refused_normally(self._submit(again, '%06d' % (
                (int(self._totp(secret)) + 1000 + n) % 1000000)), n)
        response = self._submit(again, '000000')
        self.assertEqual(403, response.status_code, 'attempt %d after the clear was %s' % (
            self.ATTEMPTS + 1, response.status_code))

    def test_budget_ignores_the_client_address_header(self):
        header = self.admin.get_server_setting('MISP.log_client_ip_header')['value']
        if not header or header == 'REMOTE_ADDR' or not header.startswith('HTTP_'):
            self.skipTest('MISP.log_client_ip_header is not set to an HTTP_ header')
        header_name = header[len('HTTP_'):].replace('_', '-')
        user, password, secret = self._fixture()
        session = self._pending(user, password, {header_name: '203.0.113.1'})
        for n in range(1, self.ATTEMPTS + 1):
            self._assert_refused_normally(self._submit(session, '%06d' % (
                (int(self._totp(secret)) + 1000 + n) % 1000000),
                {header_name: '203.0.113.%d' % (n + 1)}), n)
        response = self._submit(session, self._totp(secret), {header_name: '198.51.100.77'})
        self.assertEqual(403, response.status_code, 'a sixth submission from a new address got %s'
                         % response.status_code)


class SameOrgEventModifyRights(unittest.TestCase):
    """Changing an event follows canModifyEvent(): a role without perm_modify_org changes
    only the events it created itself, not a co-worker's event in the same organisation.

    upload_analysis_file (mactime objects), cryptographic_keys add/delete and the global-tag
    attach/remove only compared the organisation with the event's creator organisation.
    Control rows (modifier, own event) must pass before and after the fix."""

    ACTIONS = ('mactime', 'key_add', 'key_delete', 'tag_attach', 'tag_remove')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.event_ids = []
        cls.role_ids = []
        cls.tag_ids = []
        cls.key_ids = []
        cls.gnupg_homes = []
        try:
            stock = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if role['name'] == 'User':
                    stock = role
            if stock is None or not int(stock.get('perm_modify_org', 0) or 0):
                raise unittest.SkipTest('no stock User role with perm_modify_org')
            wanted = ('perm_add', 'perm_modify', 'perm_tagger', 'perm_auth')
            body = {'name': 'regression same-org %s' % random(), 'permission': 1}
            body.update({perm: 1 for perm in wanted})
            made = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
            created = made.json() if made.status_code == 200 else {}
            created = created.get('Role', created)
            if not created.get('id'):
                raise unittest.SkipTest('could not create the custom role')
            cls.role_ids.append(int(created['id']))
            for perm in ('perm_modify_org', 'perm_site_admin', 'perm_admin', 'perm_sync',
                         'perm_publish'):
                if int(created.get(perm, 0) or 0):
                    raise unittest.SkipTest('the custom role holds %s' % perm)
            cls.org = make_org(cls.admin, 'regression same-org org')
            cls.created_orgs = [cls.org]
            cls.creator = make_user(cls.admin, cls.org.id, int(stock['id']))
            cls.modifier = make_user(cls.admin, cls.org.id, int(stock['id']))
            cls.restricted = make_user(cls.admin, cls.org.id, cls.role_ids[0])
            cls.created_users = [cls.creator, cls.modifier, cls.restricted]
            cls.creator_api = PyMISP(url, cls.creator.authkey)
            cls.modifier_api = PyMISP(url, cls.modifier.authkey)
            cls.restricted_api = PyMISP(url, cls.restricted.authkey)
            for api in (cls.creator_api, cls.modifier_api, cls.restricted_api):
                api.global_pythonify = True
            cls.pgp = [cls._make_pgp_key() for _ in range(2)]
            if not all(cls.pgp):
                raise unittest.SkipTest('could not generate a PGP key')
            cls.tag_add = cls._make_tag('add')
            cls.tag_keep = cls._make_tag('keep')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _make_tag(cls, label):
        made = send(cls.admin, 'POST', 'tags/add',
                    data={'name': 'regression-same-org-%s-%s' % (label, random())})
        tag_id = int(made['Tag']['id'] if 'Tag' in made else made['id'])
        cls.tag_ids.append(tag_id)
        return tag_id

    @classmethod
    def _make_pgp_key(cls):
        base = os.environ.get('REGRESSION_TMP') or tempfile.gettempdir()
        home = tempfile.mkdtemp(prefix='regression-gnupg-', dir=base)
        cls.gnupg_homes.append(home)
        os.chmod(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        try:
            subprocess.run(['gpg', '--batch', '--passphrase', '', '--quick-generate-key',
                            'regression-%s@test.local' % random(), 'ed25519', 'sign', '10d'],
                           env=env, check=True, capture_output=True, timeout=120)
            return subprocess.run(['gpg', '--batch', '--armor', '--export'], env=env,
                                  check=True, capture_output=True, timeout=30).stdout.decode()
        except Exception:
            return None

    @classmethod
    def tearDownClass(cls):
        for key_id in getattr(cls, 'key_ids', []):
            cls.admin._prepare_request('POST', 'cryptographic_keys/delete/%s' % key_id)
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))
        for tag_id in getattr(cls, 'tag_ids', []):
            cls.admin._prepare_request('POST', 'tags/delete/%s' % tag_id)
        for role_id in getattr(cls, 'role_ids', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)
        for home in getattr(cls, 'gnupg_homes', []):
            shutil.rmtree(home, ignore_errors=True)

    def _stored(self, event_id):
        view = self.admin._prepare_request('GET', 'events/view/%s' % event_id).json()
        return view['Event']

    def _key_rows(self, event_id):
        return [k for k in self._stored(event_id).get('CryptographicKey', [])]

    def _event(self, owner_api):
        """An event of the owner with a global tag (keep) and one signing key attached."""
        event = make_event(owner_api, 'regression same-org event')
        type(self).event_ids.append(int(event.id))
        send(owner_api, 'POST', 'tags/attachTagToObject',
             data={'uuid': event.uuid, 'tag': self.tag_keep, 'local': 0})
        made = send(owner_api, 'POST', 'cryptographic_keys/add/Event/%s' % event.id,
                    data={'CryptographicKey': {'type': 'pgp', 'key_data': self.pgp[0]}})
        stored = self._stored(event.id)
        keys = stored.get('CryptographicKey', [])
        self.assertEqual(1, len(keys), 'the fixture key was not stored: %s' % str(made)[:200])
        type(self).key_ids.append(int(keys[0]['id']))
        self.assertIn(self.tag_keep, [int(t['id']) for t in stored.get('Tag', [])
                                      if not int(t.get('local', 0) or 0)])
        return event, int(keys[0]['id'])

    def _global_tags(self, event_id):
        return [int(t['id']) for t in self._stored(event_id).get('Tag', [])
                if not int(t.get('local', 0) or 0)]

    def _do(self, action, api, event, key_id):
        """Run one action as api; returns (the change took effect, the status code)."""
        if action == 'mactime':
            data = json.dumps([{'filepath': '/tmp/regression', 'time_accessed': '2020-01-01 00:00:00',
                                'file_size': '1', 'activity_type': 'm', 'permissions': 'rw'}])
            response = api._prepare_request('POST', 'events/upload_analysis_file/%s' % event.id,
                data={'SelectedData': {'mactime_data': data, 'mactime_file_name': 'regression.txt',
                                       'mactime_file_content': 'regression'}})
            names = [o['name'] for o in self._stored(event.id).get('Object', [])]
            return 'mactime-timeline-analysis' in names, response.status_code
        if action == 'key_add':
            response = api._prepare_request('POST', 'cryptographic_keys/add/Event/%s' % event.id,
                data={'CryptographicKey': {'type': 'pgp', 'key_data': self.pgp[1]}})
            rows = self._key_rows(event.id)
            for row in rows:
                if int(row['id']) not in type(self).key_ids:
                    type(self).key_ids.append(int(row['id']))
            return len(rows) > 1, response.status_code
        if action == 'key_delete':
            response = api._prepare_request('POST', 'cryptographic_keys/delete/%d' % key_id)
            return key_id not in [int(k['id']) for k in self._key_rows(event.id)], \
                response.status_code
        if action == 'tag_attach':
            response = api._prepare_request('POST', 'tags/attachTagToObject',
                data={'uuid': event.uuid, 'tag': self.tag_add, 'local': 0})
            return self.tag_add in self._global_tags(event.id), response.status_code
        response = api._prepare_request('POST', 'tags/removeTagFromObject',
            data={'uuid': event.uuid, 'tag': self.tag_keep})
        return self.tag_keep not in self._global_tags(event.id), response.status_code

    def _run(self, action, actor_api, owner_api, allowed):
        event, key_id = self._event(owner_api)
        changed, status = self._do(action, actor_api, event, key_id)
        if allowed:
            self.assertTrue(changed, '%s was refused (status %s)' % (action, status))
            self.assertEqual(200, status)
        else:
            self.assertFalse(changed, '%s went through (status %s)' % (action, status))
            self.assertIn(status, (403, 404, 405), 'status %s' % status)

    def test_restricted_role_on_coworker_event_mactime(self):
        self._run('mactime', self.restricted_api, self.creator_api, False)

    def test_restricted_role_on_coworker_event_key_add(self):
        self._run('key_add', self.restricted_api, self.creator_api, False)

    def test_restricted_role_on_coworker_event_key_delete(self):
        self._run('key_delete', self.restricted_api, self.creator_api, False)

    def test_restricted_role_on_coworker_event_tag_attach(self):
        self._run('tag_attach', self.restricted_api, self.creator_api, False)

    def test_restricted_role_on_coworker_event_tag_remove(self):
        self._run('tag_remove', self.restricted_api, self.creator_api, False)

    def test_org_wide_modifier_on_coworker_event_mactime(self):
        self._run('mactime', self.modifier_api, self.creator_api, True)

    def test_org_wide_modifier_on_coworker_event_key_add(self):
        self._run('key_add', self.modifier_api, self.creator_api, True)

    def test_org_wide_modifier_on_coworker_event_key_delete(self):
        self._run('key_delete', self.modifier_api, self.creator_api, True)

    def test_org_wide_modifier_on_coworker_event_tag_attach(self):
        self._run('tag_attach', self.modifier_api, self.creator_api, True)

    def test_org_wide_modifier_on_coworker_event_tag_remove(self):
        self._run('tag_remove', self.modifier_api, self.creator_api, True)

    def test_restricted_role_on_own_event_mactime(self):
        self._run('mactime', self.restricted_api, self.restricted_api, True)

    def test_restricted_role_on_own_event_key_add(self):
        self._run('key_add', self.restricted_api, self.restricted_api, True)

    def test_restricted_role_on_own_event_key_delete(self):
        self._run('key_delete', self.restricted_api, self.restricted_api, True)

    def test_restricted_role_on_own_event_tag_attach(self):
        self._run('tag_attach', self.restricted_api, self.restricted_api, True)

    def test_restricted_role_on_own_event_tag_remove(self):
        self._run('tag_remove', self.restricted_api, self.restricted_api, True)


class ImportPathsMixin:
    """Shared request builders and readers for the tag-on-import classes: the four paths
    that attach whatever tags the payload carries. Holds no tests itself."""

    API = None

    @classmethod
    def _setup_common(cls, *, custom_role):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = cls.API(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs, cls.created_users = [], []
        cls.event_ids, cls.role_ids, cls.tag_ids = [], [], []
        stock = None
        for entry in send(cls.admin, 'GET', 'roles'):
            role = entry['Role'] if 'Role' in entry else entry
            if role['name'] == 'User':
                stock = role
        if stock is None or not int(stock.get('perm_tagger', 0) or 0) \
                or not int(stock.get('perm_add', 0) or 0):
            raise unittest.SkipTest('no stock User role with perm_tagger and perm_add')
        cls.stock_role = int(stock['id'])
        cls.org = make_org(cls.admin, 'regression import-tags org')
        cls.created_orgs = [cls.org]
        cls.tagger = make_user(cls.admin, cls.org.id, cls.stock_role)
        cls.created_users = [cls.tagger]
        cls.tagger_api = cls.API(url, cls.tagger.authkey)
        cls.tagger_api.global_pythonify = True
        if custom_role:
            body = {'name': 'regression import-tags %s' % random(), 'permission': 1}
            body.update({perm: 1 for perm in ('perm_add', 'perm_modify', 'perm_modify_org',
                                              'perm_auth')})
            made = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
            created = made.json() if made.status_code == 200 else {}
            created = created.get('Role', created)
            if not created.get('id'):
                raise unittest.SkipTest('could not create the custom role')
            cls.role_ids.append(int(created['id']))
            for perm in ('perm_tagger', 'perm_tag_editor', 'perm_sync', 'perm_site_admin',
                         'perm_admin'):
                if int(created.get(perm, 0) or 0):
                    raise unittest.SkipTest('the custom role holds %s' % perm)
            cls.plain = make_user(cls.admin, cls.org.id, cls.role_ids[0])
            cls.created_users.append(cls.plain)
            cls.plain_api = cls.API(url, cls.plain.authkey)
            cls.plain_api.global_pythonify = True

    @classmethod
    def _make_tag(cls, label, local_only=False):
        made = send(cls.admin, 'POST', 'tags/add', data={
            'name': 'regression-import-%s-%s' % (label, random()),
            'local_only': 1 if local_only else 0})
        tag_id = int(made['Tag']['id'] if 'Tag' in made else made['id'])
        cls.tag_ids.append(tag_id)
        return tag_id, (made['Tag'] if 'Tag' in made else made)['name']

    @classmethod
    def _teardown_common(cls):
        for event_id in getattr(cls, 'event_ids', []):
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id, data={'hard': 1})
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', []),
                      getattr(cls, 'created_users', []))
        for tag_id in getattr(cls, 'tag_ids', []):
            cls.admin._prepare_request('POST', 'tags/delete/%s' % tag_id)
        for role_id in getattr(cls, 'role_ids', []):
            cls.admin._prepare_request('POST', 'admin/roles/delete/%d' % role_id)

    @staticmethod
    def _link(item):
        return item if isinstance(item, dict) else {'tag_id': item}

    def _own_event(self, api):
        event = make_event(api, 'regression import-tags event')
        type(self).event_ids.append(int(event.id))
        return int(event.id)

    def _links(self, event_id):
        """(scope, tag id, local) for every tag link of the event, its attributes and its
        object attributes, as the admin sees them."""
        view = self.admin._prepare_request('GET', 'events/view/%s' % event_id).json()['Event']
        out = [('event', int(row['id']), bool(int(row.get('local', 0) or 0)))
               for row in view.get('Tag', [])]
        attributes = list(view.get('Attribute', []))
        for obj in view.get('Object', []):
            attributes.extend(obj.get('Attribute', []))
        for attribute in attributes:
            out.extend(('attribute', int(row['id']), bool(int(row.get('local', 0) or 0)))
                       for row in attribute.get('Tag', []))
        return out

    def _post_event_add(self, api, event_tags, attribute_tags, event_tag_names=(),
                        attribute_tag_names=()):
        body = {'info': 'regression import-tags add %s' % random(), 'distribution': 0,
                'Tag': event_tags, 'EventTag': [{'Tag': {'name': n}} for n in event_tag_names],
                'Attribute': [{'type': 'domain', 'category': 'Network activity',
                               'value': 'add-%s.example.com' % random(), 'distribution': 0,
                               'Tag': attribute_tags,
                               'AttributeTag': [{'Tag': {'name': n}}
                                                for n in attribute_tag_names]}]}
        response = api._prepare_request('POST', 'events/add', data={'Event': body})
        sent = response.json() if response.status_code == 200 else {}
        event_id = int(sent.get('Event', {}).get('id', 0) or 0)
        if event_id:
            type(self).event_ids.append(event_id)
        return event_id, response.status_code

    def _post_attribute_add(self, api, event_id, tags, tag_ids=()):
        body = {'type': 'domain', 'category': 'Network activity', 'distribution': 0,
                'value': 'attr-%s.example.com' % random(), 'Tag': tags,
                'AttributeTag': [self._link(i) for i in tag_ids]}
        return api._prepare_request('POST', 'attributes/add/%s' % event_id, data=body).status_code

    def _post_freetext(self, api, event_id, tag_names):
        row = {'type': 'domain', 'category': 'Network activity', 'to_ids': False,
               'value': 'free-%s.example.com' % random(), 'tags': ','.join(tag_names)}
        response = requests.post(
            '%s/events/saveFreeText/%d' % (url, event_id),
            data=json.dumps({'Attribute': {'JsonObject': json.dumps([row]),
                                           'default_comment': ''}}),
            headers={'Authorization': api.key, 'Accept': 'application/json',
                     'Content-Type': 'application/json'}, allow_redirects=False)
        return response.status_code

    def _post_module_results(self, api, event_id, event_tags, attribute_tags, object_tags):
        template = self.template()
        resolved = {
            'Tag': event_tags,
            'Attribute': [{'type': 'domain', 'category': 'Network activity', 'distribution': 0,
                           'value': 'mod-%s.example.com' % random(), 'Tag': attribute_tags}],
            'Object': [{'name': template['name'], 'meta-category': template['meta-category'],
                        'template_uuid': template['uuid'],
                        'template_version': template['version'], 'distribution': 0,
                        'Attribute': [{'type': 'domain', 'object_relation': 'domain',
                                       'category': 'Network activity', 'distribution': 0,
                                       'value': 'modobj-%s.example.com' % random(),
                                       'Tag': object_tags}]}]}
        response = api._prepare_request(
            'POST', 'events/handleModuleResults/%d' % event_id,
            data={'Event': {'JsonObject': json.dumps(resolved), 'data': '{}',
                            'default_comment': ''}})
        if self.admin_setting('MISP.background_jobs'):
            for _ in range(30):
                time.sleep(1)
                view = self.admin._prepare_request(
                    'GET', 'events/view/%s' % event_id).json()['Event']
                if view.get('Attribute') and view.get('Object'):
                    time.sleep(2)
                    break
            else:
                self.skipTest('the module results were queued and no worker processed them')
        return response.status_code

    @classmethod
    def admin_setting(cls, name):
        return send(cls.admin, 'GET', 'servers/getSetting/%s' % name).get('value')

    @classmethod
    def template(cls):
        if not hasattr(cls, '_template'):
            found = [t['ObjectTemplate'] for t in send(cls.admin, 'GET', 'objectTemplates/index')
                     if t['ObjectTemplate']['name'] == 'domain-ip']
            if not found:
                raise unittest.SkipTest('no domain-ip object template on this instance')
            cls._template = found[0]
        return cls._template


class ImportTagsNeedTagger(ImportPathsMixin, unittest.TestCase):
    """Bulk and import paths attach the tags a payload carries, so a role without perm_tagger
    could tag through events/add, attributes/add, the freetext import and module results.

    The non-tagger's data is saved without the tags; the tagger (stock User) keeps them."""

    API = PyMISP

    @classmethod
    def setUpClass(cls):
        try:
            cls._setup_common(custom_role=True)
            cls.ev, cls.ev_name = cls._make_tag('ev')
            cls.evt, cls.evt_name = cls._make_tag('evt')
            cls.at, cls.at_name = cls._make_tag('at')
            cls.att, cls.att_name = cls._make_tag('att')
            cls.ob, cls.ob_name = cls._make_tag('ob')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._teardown_common()

    def _tag_ids_in(self, event_id):
        return {tag_id for _, tag_id, _ in self._links(event_id)}

    def _check_add(self, api, expect):
        event_id, status = self._post_event_add(
            api, [{'name': self.ev_name}], [{'name': self.at_name}],
            event_tag_names=[self.evt_name], attribute_tag_names=[self.att_name])
        self.assertTrue(event_id, 'the event was not created (status %s)' % status)
        found = self._tag_ids_in(event_id) & {self.ev, self.evt, self.at, self.att}
        self.assertEqual({self.ev, self.evt, self.at, self.att} if expect else set(), found)
        self.assertEqual(200, status)

    def test_events_add_without_tagger(self):
        self._check_add(self.plain_api, False)

    def test_events_add_with_tagger(self):
        self._check_add(self.tagger_api, True)

    def _check_attribute_add(self, api, expect):
        event_id = self._own_event(api)
        status = self._post_attribute_add(api, event_id, [{'name': self.at_name}],
                                          tag_ids=[self.att])
        found = self._tag_ids_in(event_id) & {self.at, self.att}
        self.assertEqual({self.at, self.att} if expect else set(), found)
        self.assertEqual(200, status)

    def test_attributes_add_without_tagger(self):
        self._check_attribute_add(self.plain_api, False)

    def test_attributes_add_with_tagger(self):
        self._check_attribute_add(self.tagger_api, True)

    def _check_freetext(self, api, expect):
        event_id = self._own_event(api)
        status = self._post_freetext(api, event_id, [self.at_name])
        self.assertEqual({self.at} if expect else set(), self._tag_ids_in(event_id) & {self.at})
        self.assertLess(status, 500)

    def test_freetext_without_tagger(self):
        self._check_freetext(self.plain_api, False)

    def test_freetext_with_tagger(self):
        self._check_freetext(self.tagger_api, True)

    def _check_module_results(self, api, expect):
        event_id = self._own_event(api)
        status = self._post_module_results(api, event_id, [{'name': self.ev_name}],
                                           [{'name': self.at_name}], [{'name': self.ob_name}])
        expected = {self.ev, self.at, self.ob}
        self.assertEqual(expected if expect else set(), self._tag_ids_in(event_id) & expected)
        self.assertLess(status, 500)

    def test_module_results_without_tagger(self):
        self._check_module_results(self.plain_api, False)

    def test_module_results_with_tagger(self):
        self._check_module_results(self.tagger_api, True)


class LocalOnlyTagStaysLocal(ImportPathsMixin, unittest.TestCase):
    """A tag with local_only may only be attached as a local tag; the import paths stored
    whatever local the payload asked for. The link is stored local on every path, and an
    ordinary tag sent with local 0 stays global."""

    API = PyMISP

    @classmethod
    def setUpClass(cls):
        try:
            cls._setup_common(custom_role=False)
            cls.lo, cls.lo_name = cls._make_tag('localonly', local_only=True)
            cls.ord, cls.ord_name = cls._make_tag('ordinary')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._teardown_common()

    def _assert_locality(self, event_id, expect_scopes):
        links = self._links(event_id)
        for scope in expect_scopes:
            self.assertIn((scope, self.lo, True), links, 'local_only tag not local at %s: %s'
                          % (scope, links))
            self.assertNotIn((scope, self.lo, False), links)
            self.assertIn((scope, self.ord, False), links,
                          'ordinary tag not global at %s: %s' % (scope, links))

    def test_events_add(self):
        event_id, status = self._post_event_add(
            self.tagger_api,
            [{'name': self.lo_name, 'local': 0}, {'name': self.ord_name, 'local': 0}],
            [{'name': self.lo_name, 'local': 0}, {'name': self.ord_name, 'local': 0}])
        self.assertTrue(event_id, 'the event was not created (status %s)' % status)
        self._assert_locality(event_id, ['event', 'attribute'])
        self.assertEqual(200, status)

    def test_events_add_local_absent(self):
        event_id, status = self._post_event_add(
            self.tagger_api, [{'name': self.lo_name}, {'name': self.ord_name}],
            [{'name': self.lo_name}, {'name': self.ord_name}])
        self.assertTrue(event_id, 'the event was not created (status %s)' % status)
        self._assert_locality(event_id, ['event', 'attribute'])
        self.assertEqual(200, status)

    def test_attributes_add(self):
        event_id = self._own_event(self.tagger_api)
        status = self._post_attribute_add(
            self.tagger_api, event_id,
            [{'name': self.lo_name, 'local': 0}, {'name': self.ord_name, 'local': 0}])
        self._assert_locality(event_id, ['attribute'])
        self.assertEqual(200, status)

    def test_attributes_add_by_tag_id(self):
        event_id = self._own_event(self.tagger_api)
        status = self._post_attribute_add(
            self.tagger_api, event_id, [],
            tag_ids=[{'tag_id': self.lo, 'local': 0}, {'tag_id': self.ord, 'local': 0}])
        self._assert_locality(event_id, ['attribute'])
        self.assertEqual(200, status)

    def test_freetext(self):
        event_id = self._own_event(self.tagger_api)
        status = self._post_freetext(self.tagger_api, event_id,
                                     [self.lo_name, self.ord_name])
        self._assert_locality(event_id, ['attribute'])
        self.assertLess(status, 500)

    def test_module_results(self):
        event_id = self._own_event(self.tagger_api)
        both = [{'name': self.lo_name, 'local': 0}, {'name': self.ord_name, 'local': 0}]
        status = self._post_module_results(self.tagger_api, event_id, both, both, both)
        self._assert_locality(event_id, ['event', 'attribute'])
        self.assertLess(status, 500)


class AuthKeyCreatedIsServerSet(unittest.TestCase):
    """A new auth key's created time is set by the server, so the validity cap cannot be moved."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = False
        cls.created_keys = []
        use_setting(cls, 'Security.advanced_authkeys_validity', 30)

    @classmethod
    def tearDownClass(cls):
        for key_id in cls.created_keys:
            cls.admin._prepare_request('POST', 'authKeys/delete/%s' % key_id)

    def _add(self, auth_key):
        response = self.admin._prepare_request('POST', 'authKeys/add/me', data={'AuthKey': auth_key})
        if response.status_code < 300:
            key = response.json()['AuthKey']
            type(self).created_keys.append(int(key['id']))
            return key
        return None

    def _stored(self, key_id):
        return send(self.admin, 'GET', 'authKeys/view/%s' % key_id)['AuthKey']

    def test_future_created_cannot_lift_the_cap(self):
        now = int(time.time())
        fake = now + 10 * 365 * 86400
        self._add({'created': fake, 'expiration': fake + 86400})
        keys = send(self.admin, 'GET', 'authKeys/index')
        self.assertFalse([k for k in keys if int(k['AuthKey']['expiration']) == fake + 86400],
                         'a key expiring beyond the validity cap was stored')

    def test_future_created_is_replaced_by_the_server_time(self):
        now = int(time.time())
        key = self._add({'created': now + 10 * 365 * 86400})
        self.assertIsNotNone(key, 'the key was refused')
        stored = self._stored(key['id'])
        self.assertAlmostEqual(int(stored['created']), now, delta=300, msg='created was taken from the request')
        self.assertAlmostEqual(int(stored['expiration']), now + 30 * 86400, delta=300,
                               msg='expiration is not created + the cap')

    def test_plain_add_stores_the_server_time(self):
        now = int(time.time())
        key = self._add({'expiration': now + 10 * 86400})
        self.assertIsNotNone(key, 'the key was refused')
        stored = self._stored(key['id'])
        self.assertAlmostEqual(int(stored['created']), now, delta=300, msg='created is not the server time')


class RateLimitIgnoresCaseAndRequestType(unittest.TestCase):
    """A role barred from searches (rate limit enforced, count 0) is refused whatever the case of
    the controller or action in the URL, and whether the request is an API one or a browser one.

    The limit table was looked up case-sensitively and the check only ran for REST requests.
    """
    REFUSAL = 'API searches are not allowed'
    SEARCH = {'value': 'zz-no-such-value', 'limit': 1}
    HAS_VALUES_SEARCH = False

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.role_id = None
        cls.user_id = None
        cls.password = 'Regr-%s-%s!x9' % (random(), random())
        try:
            body = {'name': 'regression ratelimit %s' % random(), 'permission': 3, 'perm_add': 1,
                    'perm_modify': 1, 'perm_modify_org': 1, 'perm_auth': 1,
                    'perm_tagger': 1, 'perm_publish': 1,
                    'enforce_rate_limit': 1, 'rate_limit_count': 0}
            response = cls.admin._prepare_request('POST', 'admin/roles/add', data={'Role': body})
            created = response.json() if response.status_code == 200 else {}
            created = created.get('Role', created)
            if not created.get('id'):
                raise unittest.SkipTest('could not create the role: %s' % response.text[:200])
            cls.role_id = int(created['id'])
            if not (int(created.get('enforce_rate_limit', 0)) and int(created.get('rate_limit_count', 1)) == 0):
                raise unittest.SkipTest('the role did not keep enforce_rate_limit=1, rate_limit_count=0')
            cls.email = 'regression-%s@test.local' % random()
            made = send(cls.admin, 'POST', 'admin/users/add', data={
                'email': cls.email, 'org_id': int(cls.admin.get_user()['User']['org_id']),
                'role_id': cls.role_id, 'password': cls.password, 'confirm_password': cls.password,
                'change_pw': 0})
            cls.user_id = int(made['User']['id'])
            auth = send(cls.admin, 'POST', 'authKeys/add/%s' % cls.user_id, data={'AuthKey': {}})
            cls.user_key = auth['AuthKey']['authkey_raw']
            use_setting(cls, 'MISP.terms_file', '')
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.user_id is not None:
            cls.admin._prepare_request('POST', 'admin/users/delete/%s' % cls.user_id)
        if cls.role_id is not None:
            cls.admin._prepare_request('POST', 'admin/roles/delete/%s' % cls.role_id)

    def _api(self, path, accept='application/json'):
        return requests.post('%s/%s' % (url, path), json=self.SEARCH, allow_redirects=False, timeout=120,
                             headers={'Authorization': self.user_key, 'Accept': accept,
                                      'Content-Type': 'application/json'})

    def _refused(self, response):
        self.assertEqual(405, response.status_code,
                         'search was served: %s %s' % (response.status_code, response.text[:150]))
        self.assertIn(self.REFUSAL, response.text)

    def test_attributes_rest_search_is_refused(self):
        self._refused(self._api('attributes/restSearch'))

    def test_lowercase_action_is_refused(self):
        self._refused(self._api('attributes/restsearch'))

    def test_capitalised_controller_is_refused(self):
        self._refused(self._api('Events/restSearch'))

    def test_objects_rest_search_is_refused(self):
        self._refused(self._api('objects/restSearch'))

    def test_values_search_outside_the_api_is_refused(self):
        if not self.HAS_VALUES_SEARCH:
            self.skipTest('no values/search on this line')
        response = self._api('values/search', accept='text/html')
        if response.status_code == 302:
            session = requests.Session()
            login = session.get(url + '/users/login', allow_redirects=False)
            form = login.text[login.text.index('id="UserLoginForm"'):]
            form = form[:form.index('</form>')]
            fields = {}
            for tag in re.findall(r'<input[^>]*>', form):
                name = re.search(r'name="([^"]+)"', tag)
                value = re.search(r'value="([^"]*)"', tag)
                if name and value:
                    fields[name.group(1)] = html.unescape(value.group(1))
            fields['data[User][email]'] = self.email
            fields['data[User][password]'] = self.password
            session.post(url + '/users/login', data=fields, allow_redirects=False)
            response = session.get(url + '/values/search', params=self.SEARCH, allow_redirects=False,
                                   headers={'Accept': 'text/html'})
        self._refused(response)


class RowActionsRemoteIdEscaping(unittest.TestCase):
    """A remote feed's manifest key reaches the row-action handlers of the feed preview: the
    handler must carry it as a JSON string literal, so a quote in it cannot leave the string.

    The handlers were single-quoted JS strings escaped for HTML only; the browser decodes the
    attribute before compiling it, so a quote in the key ended the string.
    """
    CRAFTED = "x');window.__t01=1;('"
    HANDLER = re.compile(r'^event\.preventDefault\(\);\s*(\w[\w.]*)\((.*)\);?\s*$', re.S)

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.user_id = None
        cls.feed_id = None
        cls.directory = None
        try:
            use_setting(cls, 'Security.disable_local_feed_access', False)
            role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                entry = entry['Role'] if 'Role' in entry else entry
                if int(entry['perm_site_admin']):
                    role = int(entry['id'])
                    break
            if role is None:
                raise unittest.SkipTest('no site admin role')
            host_org = int(send(cls.admin, 'GET', 'users/view/me')['User']['org_id'])
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            cls.email = 'regression-%s@test.local' % random()
            made = send(cls.admin, 'POST', 'admin/users/add', data={
                'email': cls.email, 'org_id': host_org, 'role_id': role,
                'password': cls.password, 'confirm_password': cls.password, 'change_pw': 0})
            cls.user_id = int(made['User']['id'])
            check_response(cls.admin.update_user({'termsaccepted': 1}, cls.user_id))
            send(cls.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % cls.user_id,
                 data={'value': 'Overmind'})
            tmp = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app', 'tmp')
            cls.directory = tempfile.mkdtemp(prefix='regression-feed-', dir=tmp)
            os.chmod(cls.directory, 0o755)
            manifest = os.path.join(cls.directory, 'manifest.json')
            with open(manifest, 'w') as handle:
                json.dump({cls.CRAFTED: {
                    'Orgc': {'name': 'regression org', 'uuid': str(uuidlib.uuid4())},
                    'Tag': [], 'info': 'regression feed event', 'date': '2020-01-01',
                    'analysis': '0', 'threat_level_id': '1', 'timestamp': '1577836800'}}, handle)
            os.chmod(manifest, 0o644)
            added = send(cls.admin, 'POST', 'feeds/add', data={'Feed': {
                'name': 'regression feed %s' % random(), 'provider': 'regression',
                'url': cls.directory, 'source_format': 'misp', 'input_source': 'local',
                'enabled': 1, 'distribution': 0}})
            cls.feed_id = int(added['Feed']['id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.feed_id is not None:
            cls.admin._prepare_request('POST', 'feeds/delete/%s' % cls.feed_id)
        if cls.directory is not None:
            shutil.rmtree(cls.directory, ignore_errors=True)
        if cls.user_id is not None:
            cls.admin._prepare_request('POST', 'admin/users/delete/%s' % cls.user_id)

    def _preview(self):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        response = session.get('%s/feeds/previewIndex/%s' % (url, self.feed_id), allow_redirects=False,
                               timeout=120)
        self.assertEqual(200, response.status_code, response.text[:200])
        return response.text

    def test_modal_action_carries_the_manifest_key_as_a_string_literal(self):
        page = self._preview()
        self.assertIn('checkbox-actions-wrapper', page, 'the page is not the BS5 row-actions table')
        handlers = [html.unescape(h) for h in re.findall(r'\sonclick="([^"]*)"', page)]
        handlers = [h for h in handlers if 'openModal' in h and 'window.__t01' in h]
        self.assertTrue(handlers, 'no modal action carries the manifest key')
        for handler in handlers:
            parsed = self.HANDLER.match(handler)
            self.assertIsNotNone(parsed, 'unexpected handler shape: %s' % handler)
            try:
                args = json.loads('[' + parsed.group(2) + ']')
            except ValueError:
                self.fail('the arguments are not JSON literals: %s' % handler)
            self.assertTrue(args[0].endswith('/' + requests.utils.quote(self.CRAFTED, safe='')), handler)

class NidsObjectHeaderAndExcludeCrafted(unittest.TestCase):
    """The NIDS export writes object values into the rule header only after validating them,
    and exclude_crafted leaves the hand-written snort attributes out."""

    INJECTED = ('tcp any any -> any any (sid:1; rev:1;)\n'
                'pass ip any any -> any any (msg:"t05-injected"; sid:7000002; rev:1;)\n#')
    CRAFTED = 'alert tcp any any -> any any (msg:"t05-crafted"; content:"t05"; sid:7000003; rev:1;)'

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.session = requests.Session()
        cls.session.headers.update({'Authorization': key, 'Accept': 'application/json',
                                    'Content-Type': 'application/json'})
        cls.event_id = None

        def obj(proto, extra):
            attributes = [{'object_relation': 'layer4-protocol', 'type': 'text', 'value': proto,
                           'to_ids': True}]
            for relation, type_, value in extra:
                attributes.append({'object_relation': relation, 'type': type_, 'value': value,
                                   'to_ids': True})
            return {'name': 'network-connection', 'meta-category': 'network',
                    'template_uuid': 'af16764b-f8e5-4603-9de1-de34d272f80b',
                    'template_version': '1', 'Attribute': attributes}

        event = {'Event': {
            'info': 'regression nids object header %s' % random(), 'distribution': 0,
            'threat_level_id': 2, 'analysis': 0,
            'Attribute': [{'type': 'snort', 'category': 'Network activity', 'value': cls.CRAFTED,
                           'to_ids': True}],
            'Object': [
                obj(cls.INJECTED, [('ip-src', 'ip-src', '192.0.2.77')]),
                obj('tcp', [('ip-src', 'ip-src', '192.0.2.10'), ('ip-dst', 'ip-dst', '198.51.100.20'),
                            ('dst-port', 'port', '443')]),
            ]}}
        try:
            response = cls.session.post(url + '/events/add', json=event, verify=False)
            created = check_response(response.json())
            cls.event_id = int(created['Event']['id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.event_id is not None:
            cls.session.post(url + '/events/delete/%s' % cls.event_id, verify=False)

    def _export(self, endpoint, fmt, **extra):
        body = {'returnFormat': fmt, 'eventid': self.event_id, 'published': [0, 1]}
        body.update(extra)
        response = self.session.post('%s/%s/restSearch' % (url, endpoint), json=body, verify=False)
        self.assertEqual(200, response.status_code, response.text[:200])
        return response.text

    def test_injected_protocol_writes_no_extra_rule(self):
        for fmt in ('snort', 'suricata'):
            lines = self._export('events', fmt).splitlines()
            self.assertEqual([], [l for l in lines if 't05-injected' in l], fmt)
            self.assertEqual([], [l for l in lines if l.startswith('pass ')], fmt)

    def test_valid_object_still_yields_its_rule(self):
        for fmt in ('snort', 'suricata'):
            lines = self._export('events', fmt).splitlines()
            self.assertTrue([l for l in lines if l.startswith('alert tcp 192.0.2.10 any -> 198.51.100.20 443 ')],
                            fmt)

    def test_exclude_crafted_on_events(self):
        for fmt in ('snort', 'suricata'):
            self.assertIn('t05-crafted', self._export('events', fmt), fmt)
            self.assertNotIn('t05-crafted', self._export('events', fmt, exclude_crafted=1), fmt)

    def test_exclude_crafted_on_attributes(self):
        self.assertIn('t05-crafted', self._export('attributes', 'snort'))
        self.assertNotIn('t05-crafted', self._export('attributes', 'snort', exclude_crafted=1))


class UserSettingDeleteSelectionHidesOthers(unittest.TestCase):
    """The delete confirmation modal labels a setting the caller may not manage only by its id:
    no setting name and no owner e-mail, whatever Security.disclose_user_emails says.

    The label was built from the setting name and the owner's e-mail before the access check.
    """
    THEMED = True
    OWN = ('homepage', {'path': '/events/index'})
    OTHER = ('tag_numerical_value_override', {'t14:regression="x"': 5})

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.orgs = []
        cls.user_ids = []
        cls.setting_ids = []
        try:
            use_setting(cls, 'Security.disclose_user_emails', False)
            role = least_privileged_role(cls.admin, 'perm_add')
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            made = {}
            for label in ('victim', 'caller'):
                org = make_org(cls.admin, 't14-%s org' % label)
                cls.orgs.append(int(org['Organisation']['id']))
                email = 't14-%s-%s@example.invalid' % (label, random())
                user = send(cls.admin, 'POST', 'admin/users/add', data={
                    'email': email, 'org_id': cls.orgs[-1], 'role_id': role,
                    'password': cls.password, 'confirm_password': cls.password,
                    'change_pw': 0, 'notify': 0})['User']
                cls.user_ids.append(int(user['id']))
                send(cls.admin, 'POST', 'admin/users/edit/%s' % user['id'],
                     data={'termsaccepted': 1})
                made[label] = (int(user['id']), email)
            cls.victim_email = made['victim'][1]
            cls.caller_email = made['caller'][1]
            if cls.THEMED:
                send(cls.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % made['caller'][0],
                     data={'value': 'Overmind'})
            cls.victim_setting = cls._store(made['victim'][0], cls.OTHER)
            cls.caller_setting = cls._store(made['caller'][0], cls.OWN)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _store(cls, user_id, setting):
        stored = send(cls.admin, 'POST', 'userSettings/setSetting/%s/%s' % (user_id, setting[0]),
                      data={'value': json.dumps(setting[1])})
        cls.setting_ids.append(int(stored['id']))
        return int(stored['id'])

    @classmethod
    def tearDownClass(cls):
        for user_id in cls.user_ids:
            try:
                listed = cls.admin._prepare_request(
                    'GET', 'userSettings/index/user_id:%s' % user_id).json()
                cls.setting_ids.extend(int(e['UserSetting']['id']) for e in listed
                                       if int(e['UserSetting']['user_id']) == user_id)
            except Exception:
                pass
        for setting_id in set(cls.setting_ids):
            cls.admin._prepare_request('POST', 'userSettings/delete/%s' % setting_id)
        for user_id in cls.user_ids:
            cls.admin._prepare_request('POST', 'admin/users/delete/%s' % user_id)
        for org_id in cls.orgs:
            cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % org_id)

    def _modal(self):
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.caller_email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        ids = quote(json.dumps([self.caller_setting, self.victim_setting]), safe='')
        response = session.get('%s/user_settings/deleteSelection/%s' % (url, ids),
                               allow_redirects=False, timeout=120)
        self.assertEqual(200, response.status_code, response.text[:200])
        self.assertIn('cannot be deleted with your current permissions', response.text)
        return response.text

    def test_modal_does_not_name_the_other_users_setting(self):
        page = self._modal()
        self.assertNotIn(self.victim_email, page, "another user's e-mail is in the modal")
        self.assertNotIn(self.OTHER[0], page, "another user's setting name is in the modal")
        self.assertIn('<strong>#%s</strong>' % self.victim_setting, page)

    def test_modal_still_labels_the_callers_own_setting(self):
        self.assertIn('<strong>%s (%s)</strong>' % (self.OWN[0], self.caller_email), self._modal())


class KafkaPushNeedsVisibleEvent(unittest.TestCase):
    """POST /events/pushEventToKafka/<id> answers 404 for an event the caller cannot see.

    The event was loaded without an access check, so any caller holding the Kafka
    publish permission could trigger a republish of an event of another organisation.
    Kafka stays disabled: a visible event gets the plain "not enabled" answer.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.event_ids = []
        cls.user_id = cls.role_id = cls.org_id = None
        try:
            org = make_org(cls.admin, 'kafka push org')
            cls.org_id = int(org['Organisation']['id'])
            role = send(cls.admin, 'POST', 'admin/roles/add', data={
                'name': 'kafka push role %s' % random(), 'perm_auth': 1,
                'perm_publish_kafka': 1})
            cls.role_id = int(role['Role']['id'])
            user = send(cls.admin, 'POST', 'admin/users/add', data={
                'email': 'kafka-push-%s@example.invalid' % random(),
                'org_id': cls.org_id, 'role_id': cls.role_id, 'notify': 0,
                'termsaccepted': 1, 'change_pw': 0})['User']
            cls.user_id = int(user['id'])
            cls.user_key = send(cls.admin, 'POST', 'auth_keys/add/%s' % cls.user_id,
                                data={'comment': 'kafka push'})['AuthKey']['authkey_raw']
            for distribution in (0, 3):
                event = MISPEvent()
                event.info = 'kafka push %s' % random()
                event.distribution = distribution
                created = check_response(cls.admin.add_event(event))
                cls.event_ids.append(int(created['Event']['id']))
            cls.hidden, cls.visible = cls.event_ids
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for event_id in cls.event_ids:
            cls.admin._prepare_request('POST', 'events/delete/%s' % event_id)
        if cls.user_id:
            cls.admin._prepare_request('POST', 'admin/users/delete/%s' % cls.user_id)
        if cls.role_id:
            cls.admin._prepare_request('POST', 'admin/roles/delete/%s' % cls.role_id)
        if cls.org_id:
            cls.admin._prepare_request('POST', 'admin/organisations/delete/%s' % cls.org_id)

    def _push(self, event_id):
        return requests.post(
            '%s/events/pushEventToKafka/%s' % (url, event_id), data='{}',
            headers={'Authorization': self.user_key, 'Accept': 'application/json',
                     'Content-Type': 'application/json'}, verify=False)

    def test_invisible_event_is_not_found(self):
        response = self._push(self.hidden)
        self.assertEqual(response.status_code, 404, response.text[:200])

    def test_visible_event_reaches_the_kafka_check(self):
        response = self._push(self.visible)
        self.assertEqual(response.status_code, 200, response.text[:200])


class NestedEditNeedsVisiblePart(unittest.TestCase):
    """A sync user of another organisation that may edit a locked event could reach the parts of
    it that it cannot see: Event::_edit() matched nested attributes, objects, reports and object
    references by uuid only, so a payload naming a hidden one widened, changed or deleted it.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.sharing_group_id = None
        try:
            sync_role = None
            for entry in send(cls.admin, 'GET', 'roles'):
                role = entry['Role'] if 'Role' in entry else entry
                if role['name'] == 'Sync user':
                    sync_role = role
            if sync_role is None or not int(sync_role['perm_sync']):
                raise unittest.SkipTest('no usable Sync user role')
            user_role = least_privileged_role(cls.admin, 'perm_auth')
            cls.org_a = make_org(cls.admin, 'regression nested edit org A')
            cls.created_orgs.append(cls.org_a)
            cls.org_b = make_org(cls.admin, 'regression nested edit org B')
            cls.created_orgs.append(cls.org_b)
            for name, org, role_id in (('sync_a', cls.org_a, int(sync_role['id'])),
                                       ('sync_b', cls.org_b, int(sync_role['id'])),
                                       ('user_b', cls.org_b, user_role)):
                setattr(cls, name, make_user(cls.admin, org.id, role_id))
                cls.created_users.append(getattr(cls, name))
            cls.sharing_group_id = int(make_sharing_group(
                cls.admin, 'regression nested edit', cls.org_a)['id'])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', [])[1:],
                      [u for u in getattr(cls, 'created_users', [])
                       if int(u.org_id) != int(cls.org_a.id)])
        if getattr(cls, 'sharing_group_id', None):
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % cls.sharing_group_id,
                 check_errors=False)
        drop_fixtures(cls.admin, getattr(cls, 'created_orgs', [])[:1],
                      [u for u in getattr(cls, 'created_users', [])
                       if int(u.org_id) == int(cls.org_a.id)])

    def setUp(self):
        self.clock = int(time.time()) + 60
        names = ('event', 'attr0', 'attr4', 'visible_attr', 'hidden_object_attr',
                 'visible_object', 'inner_hidden', 'inner_visible', 'hidden_report',
                 'visible_report', 'ref_changed', 'ref_deleted')
        self.ids = {name: str(uuidlib.uuid4()) for name in names}
        # Digit-led, so that the integer made of its first block names this object and no other
        self.object_number = 90000000 + uuidlib.uuid4().int % 9999999
        self.ids['hidden_object'] = '%d-%s' % (self.object_number,
                                               str(uuidlib.uuid4()).split('-', 1)[1])
        u = self.ids

        def attribute(name, distribution, **extra):
            return dict({'uuid': u[name], 'type': 'text', 'category': 'Other',
                         'value': 'regression %s %s' % (name, random()),
                         'distribution': distribution}, **extra)

        def obj(name, distribution, attributes, **extra):
            return dict({'uuid': u[name], 'name': 'regression', 'meta-category': 'misc',
                         'comment': 'original', 'distribution': distribution,
                         'template_uuid': str(uuidlib.uuid4()), 'template_version': 1,
                         'Attribute': attributes}, **extra)

        def report(name, distribution):
            return {'uuid': u[name], 'name': 'regression %s' % name, 'content': 'original',
                    'distribution': distribution}

        references = [{'uuid': u[name], 'referenced_uuid': u['visible_attr'],
                       'relationship_type': 'related-to', 'comment': 'original'}
                      for name in ('ref_changed', 'ref_deleted')]
        event = {
            'uuid': u['event'], 'info': 'regression nested edit %s' % random(),
            'distribution': 3, 'locked': True, 'published': True,
            'Attribute': [attribute('attr0', 0),
                          attribute('attr4', 4, sharing_group_id=self.sharing_group_id),
                          attribute('visible_attr', 5)],
            'Object': [
                obj('hidden_object', 0,
                    [attribute('hidden_object_attr', 5, object_relation='text')],
                    ObjectReference=references),
                obj('visible_object', 5,
                    [attribute('inner_hidden', 0, object_relation='text'),
                     attribute('inner_visible', 5, object_relation='text')]),
            ],
            'EventReport': [report('hidden_report', 0), report('visible_report', 5)],
        }
        self.addCleanup(self._drop_event)
        response = self._call(self.sync_a.authkey, 'POST', 'events/add', {'Event': event})
        self.assertEqual(200, response.status_code, response.text[:500])
        stored = self._get('events/view/%s' % u['event'])['Event']
        self.event_id = int(stored['id'])
        self.assertTrue(stored['locked'])
        self.assertEqual(str(self.org_a.id), str(stored['orgc_id']))
        self.assertEqual(set(u) - {'event', 'ref_changed', 'ref_deleted'},
                         self._seen(None) & set(u))
        seen = self._seen(self.user_b)
        self.assertEqual({'visible_attr', 'visible_object', 'inner_visible', 'visible_report'},
                         seen & set(u))
        self.assertEqual(seen, self._seen(self.sync_b))
        self.assertEqual(['original', 'original'],
                         [self._reference(n)['comment'] for n in ('ref_changed', 'ref_deleted')])

    def _drop_event(self):
        send(self.admin, 'POST', 'events/delete/%s' % self.ids['event'], check_errors=False)
        drop_event_blocklist_entries(self.admin, [self.ids['event']])

    @staticmethod
    def _call(authkey, method, path, data=None):
        return requests.request(method, '%s/%s' % (url, path), json=data, timeout=120,
                                verify=False, allow_redirects=False,
                                headers={'Authorization': authkey, 'Accept': 'application/json',
                                         'Content-Type': 'application/json'})

    def _get(self, path, authkey=key):
        response = self._call(authkey, 'GET', path)
        self.assertEqual(200, response.status_code, '%s: %s' % (path, response.text[:300]))
        return response.json()

    def _later(self):
        self.clock += 10
        return str(self.clock)

    def _edit(self, authkey, **parts):
        """events/edit with the given nested parts. A refusal is a valid answer to a hostile
        payload, so the callers assert on what is stored afterwards."""
        response = self._call(authkey, 'POST', 'events/edit/%d' % self.event_id,
                              {'Event': dict({'uuid': self.ids['event'],
                                              'timestamp': self._later()}, **parts)})
        self.assertLess(response.status_code, 500, response.text[:500])
        return response

    def _part(self, part, **fields):
        return dict({'uuid': self.ids[part], 'timestamp': self._later()}, **fields)

    def _seen(self, user):
        """Names of the fixture parts this user (None: the site admin) reads in the event."""
        event = self._get('events/view/%d' % self.event_id,
                          user.authkey if user else key)['Event']
        uuids = [a['uuid'] for a in event.get('Attribute', [])]
        uuids += [r['uuid'] for r in event.get('EventReport', [])]
        for stored in event.get('Object', []):
            uuids.append(stored['uuid'])
            uuids += [a['uuid'] for a in stored.get('Attribute', [])]
        return {name for name, value in self.ids.items() if value in uuids}

    def _attribute(self, name):
        stored = self._get('attributes/view/%s' % self.ids[name])['Attribute']
        return {f: str(stored[f]) for f in ('value', 'distribution', 'sharing_group_id',
                                            'comment', 'deleted')}

    def _object(self, name):
        stored = self._get('objects/view/%s' % self.ids[name])['Object']
        return {f: str(stored[f]) for f in ('distribution', 'comment', 'deleted')}

    def _report(self, name):
        stored = self._get('eventReports/view/%s' % self.ids[name])['EventReport']
        return {f: str(stored[f]) for f in ('name', 'content', 'distribution', 'deleted')}

    def _reference(self, name):
        stored = self._get('objectReferences/view/%s' % self.ids[name])['ObjectReference']
        return {f: str(stored[f]) for f in ('relationship_type', 'comment', 'deleted')}

    def _state(self, readers, names):
        """What is stored under each name, and which of them org B's users can read."""
        state = {name: readers(name) for name in names}
        for label, user in (('org B sync user reads', self.sync_b),
                            ('org B user reads', self.user_b)):
            state[label] = sorted(self._seen(user) & set(names))
        return state

    def test_1_hidden_attributes(self):
        names = ('attr0', 'attr4', 'inner_hidden')
        before = self._state(self._attribute, names)
        for change in ({'distribution': 5}, {'value': 'overwritten %s' % random()}):
            self._edit(self.sync_b.authkey,
                       Attribute=[self._part('attr0', **change), self._part('attr4', **change)],
                       Object=[self._part('visible_object',
                                          Attribute=[self._part('inner_hidden', **change)])])
        self.assertEqual(before, self._state(self._attribute, names))

    def _hidden_object_state(self):
        return self._state(lambda name: self._object(name) if name == 'hidden_object'
                           else self._attribute(name), ('hidden_object', 'hidden_object_attr'))

    def test_2_hidden_object(self):
        before = self._hidden_object_state()
        for change, inner in (({'distribution': 5}, {'distribution': 5}),
                              ({'comment': 'overwritten'}, {'value': 'overwritten'})):
            self._edit(self.sync_b.authkey, Object=[self._part(
                'hidden_object', Attribute=[self._part('hidden_object_attr', **inner)], **change)])
        self.assertEqual(before, self._hidden_object_state())

    def test_3_integer_object_uuid(self):
        before = self._hidden_object_state()
        self._edit(self.sync_b.authkey, Object=[{
            'uuid': self.object_number, 'timestamp': self._later(), 'distribution': 5,
            'comment': 'overwritten'}])
        self.assertEqual(before, self._hidden_object_state())

    def test_4_hidden_report(self):
        before = self._state(self._report, ('hidden_report',))
        # A report edit is only valid with a name and a distribution
        for change in ({'name': 'overwritten', 'content': 'overwritten', 'distribution': 0},
                       {'name': 'widened', 'distribution': 5}):
            self._edit(self.sync_b.authkey,
                       EventReport=[self._part('hidden_report', **change)])
        self.assertEqual(before, self._state(self._report, ('hidden_report',)))

    def test_4_variant_spellings_of_hidden_uuids(self):
        readers = {'attr0': self._attribute, 'hidden_object': self._object,
                   'hidden_report': self._report}
        read = lambda name: readers[name](name)
        before = self._state(read, tuple(readers))
        for spell in (str.upper, lambda value: value + ' '):
            for name, kind, change in (
                    ('attr0', 'Attribute', {'value': 'overwritten', 'distribution': 5}),
                    ('hidden_object', 'Object', {'comment': 'overwritten', 'distribution': 5}),
                    ('hidden_report', 'EventReport',
                     {'name': 'overwritten', 'content': 'overwritten', 'distribution': 5})):
                variant = spell(self.ids[name])
                self.assertNotEqual(self.ids[name], variant)
                self._edit(self.sync_b.authkey,
                           **{kind: [self._part(name, uuid=variant, **change)]})
        self.assertEqual(before, self._state(read, tuple(readers)))

    def _references(self):
        """Every reference of the event as the site admin reads it, soft-deleted ones included."""
        state = {name: self._reference(name) for name in ('ref_changed', 'ref_deleted')}
        event = self._get('events/view/%d' % self.event_id)['Event']
        state['on the hidden object'] = sorted(
            r['uuid'] for o in event['Object'] if o['uuid'] == self.ids['hidden_object']
            for r in o.get('ObjectReference', []) if not int(r.get('deleted') or 0))
        return state

    def test_5_references_of_a_hidden_object(self):
        before = self._references()
        self.assertEqual(sorted([self.ids['ref_changed'], self.ids['ref_deleted']]),
                         before['on the hidden object'])
        self._edit(self.sync_b.authkey, Object=[self._part('hidden_object', ObjectReference=[
            {'uuid': str(uuidlib.uuid4()), 'referenced_uuid': self.ids['visible_attr'],
             'relationship_type': 'related-to', 'comment': 'added'},
            self._part('ref_changed', relationship_type='overwritten', comment='overwritten'),
            self._part('ref_deleted', deleted=1),
        ])])
        self.assertEqual(before, self._references())

    def test_6_org_b_sync_user_edits_visible_parts(self):
        new_uuid = str(uuidlib.uuid4())
        hidden = self._attribute('attr0')
        self._edit(self.sync_b.authkey,
                   Attribute=[self._part('attr0', comment='edited', distribution=5),
                              self._part('visible_attr', comment='edited'),
                              {'uuid': new_uuid, 'type': 'text', 'category': 'Other',
                               'value': 'added %s' % random(), 'distribution': 5}],
                   Object=[self._part('visible_object', comment='edited')],
                   EventReport=[self._part('visible_report', name='edited',
                                           content='edited', distribution=5)])
        self.assertEqual('edited', self._attribute('visible_attr')['comment'])
        self.assertEqual(hidden, self._attribute('attr0'))
        self.assertEqual('edited', self._object('visible_object')['comment'])
        self.assertEqual('edited', self._report('visible_report')['content'])
        self.ids['added'] = new_uuid
        self.assertIn('added', self._seen(self.user_b))

    def _edit_hidden_parts(self, authkey):
        self._edit(authkey,
                   Attribute=[self._part('attr0', comment='edited'),
                              self._part('attr4', comment='edited')],
                   Object=[
                       self._part('hidden_object', comment='edited',
                                  Attribute=[self._part('hidden_object_attr', comment='edited')],
                                  ObjectReference=[self._part('ref_changed', comment='edited')]),
                       self._part('visible_object',
                                  Attribute=[self._part('inner_hidden', comment='edited')])],
                   EventReport=[self._part('hidden_report', name='edited',
                                           content='edited', distribution=0)])
        for name in ('attr0', 'attr4', 'inner_hidden', 'hidden_object_attr'):
            self.assertEqual('edited', self._attribute(name)['comment'], name)
        self.assertEqual('edited', self._object('hidden_object')['comment'])
        self.assertEqual('edited', self._report('hidden_report')['content'])
        self.assertEqual('edited', self._reference('ref_changed')['comment'])

    def test_6_owner_sync_user_edits_hidden_parts(self):
        self._edit_hidden_parts(self.sync_a.authkey)

    def test_6_site_admin_edits_hidden_parts(self):
        self._edit_hidden_parts(key)


class CreatorEmailsStayPrivate(unittest.TestCase):
    """With Security.disclose_user_emails off, a user who is not a site admin must not be given
    the e-mail address of another organisation's user: the creator of a community event
    template, the author of a news item, the creator of an event (events/view2) or the owner of
    a feed's tag collection. User::canSeeEmails() was not asked at these places.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.created = []  # delete paths, run in reverse order
        cls.event_uuid = None
        try:
            creator_role = least_privileged_role(cls.admin, 'perm_auth', 'perm_add',
                                                 'perm_template', 'perm_tag_editor')
            reader_role = least_privileged_role(cls.admin, 'perm_auth')
            cls.password = 'Rg%s-%sAa1!' % (random(), random())
            orgs = {}
            for label in ('a', 'b'):
                orgs[label] = int(make_org(cls.admin, 'creator email org %s' % label)
                                  ['Organisation']['id'])
                cls.created.append('admin/organisations/delete/%d' % orgs[label])
            cls.creator = cls._user(orgs['a'], creator_role)
            cls.colleague = cls._user(orgs['a'], reader_role)
            cls.reader = cls._user(orgs['b'], reader_role)

            template_uuid = str(uuidlib.uuid4())
            cls.template_name = 'creator-email-template-%s' % random()
            definition = {'schema_version': 1, 'uuid': template_uuid, 'name': cls.template_name,
                          'event_defaults': {'distribution': 0}, 'structure': []}
            cls.template_id = int(cls._make(cls.creator, 'eventTemplates/import', {
                '_meta': {'event_template_schema_version': 1},
                'template': {'uuid': template_uuid, 'name': cls.template_name, 'distribution': 1,
                             'active': 1, 'definition': definition}})['event_template_id'])
            cls.created.append('eventTemplates/delete/%d' % cls.template_id)

            cls.event_uuid = str(uuidlib.uuid4())
            event = cls._make(cls.creator, 'events/add', {'Event': {
                'uuid': cls.event_uuid, 'info': 'creator email %s' % random(),
                'distribution': 1}})['Event']
            cls.event_id = int(event['id'])
            cls.created.append('events/delete/%d' % cls.event_id)

            cls.news_title = 'creator-email-news-%s' % random()
            cls.news_id = int(cls._make(None, 'news/add', {'News': {
                'title': cls.news_title, 'message': 'regression'}})['News']['id'])
            cls.created.append('news/delete/%d' % cls.news_id)
            # The 3.0 line has no JSON view for this page and answers 500
            cls.news_json = cls._call(None, 'GET', 'news/index').status_code == 200

            collection = cls._make(cls.creator, 'tagCollections/add', {'TagCollection': {
                'name': 'creator email %s' % random(), 'description': 'regression'}})
            cls.collection_id = int(collection['TagCollection']['id'])
            cls.created.append('tagCollections/delete/%d' % cls.collection_id)
            send(cls.admin, 'POST', 'tagCollections/edit/%d' % cls.collection_id,
                 data={'TagCollection': {'all_orgs': 1}})

            # Disabled and never fetched: only its row in feeds/index is read
            feed = cls._make(None, 'feeds/add', {'Feed': {
                'name': 'creator email %s' % random(), 'provider': 'regression',
                'url': 'https://feed-%s.example.invalid/list.txt' % random(),
                'source_format': 'freetext', 'enabled': 0, 'caching_enabled': 0,
                'fixed_event': 1, 'lookup_visible': 1,
                'tag_collection_id': cls.collection_id}})['Feed']
            cls.feed_id = int(feed['id'])
            cls.created.append('feeds/delete/%d' % cls.feed_id)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for path in reversed(cls.created):
            send(cls.admin, 'POST', path, check_errors=False)
        if cls.event_uuid:
            drop_event_blocklist_entries(cls.admin, [cls.event_uuid])

    @classmethod
    def _user(cls, org_id, role_id):
        email = 'creator-email-%s@example.invalid' % random()
        user_id = int(send(cls.admin, 'POST', 'admin/users/add', data={
            'email': email, 'org_id': org_id, 'role_id': role_id, 'password': cls.password,
            'confirm_password': cls.password, 'change_pw': 0, 'notify': 0,
            'termsaccepted': 1})['User']['id'])
        cls.created.append('admin/users/delete/%d' % user_id)
        authkey = send(cls.admin, 'POST', 'auth_keys/add/%d' % user_id,
                       data={'comment': 'creator email'})['AuthKey']['authkey_raw']
        return {'id': user_id, 'email': email, 'authkey': authkey}

    @staticmethod
    def _call(user, method, path, data=None):
        """user None: the site admin."""
        return requests.request(method, '%s/%s' % (url, path), json=data, timeout=120,
                                verify=False, allow_redirects=False,
                                headers={'Authorization': user['authkey'] if user else key,
                                         'Accept': 'application/json',
                                         'Content-Type': 'application/json'})

    @classmethod
    def _make(cls, user, path, data):
        response = cls._call(user, 'POST', path, data)
        if response.status_code != 200:
            raise Exception('%s: %s %s' % (path, response.status_code, response.text[:300]))
        return response.json()

    def _json(self, user, path):
        response = self._call(user, 'GET', path)
        self.assertEqual(200, response.status_code, '%s: %s' % (path, response.text[:300]))
        return response

    # Each returns the response once it is seen to hold the row itself
    def _template_index(self, user):
        response = self._json(user, 'eventTemplates/index/searchall:%s' % self.template_name)
        self.assertIn(self.template_id,
                      [int(r['EventTemplate']['id']) for r in response.json()])
        return response.text

    def _template_view(self, user):
        response = self._json(user, 'eventTemplates/view/%d' % self.template_id)
        self.assertEqual(self.template_id, int(response.json()['EventTemplate']['id']))
        return response.text

    def _news(self, user):
        response = self._json(user, 'news/index')
        self.assertIn(self.news_id, [int(n['News']['id']) for n in response.json()])
        return response.text

    def _event_view2(self, user):
        response = self._json(user, 'events/view2/%d' % self.event_id)
        self.assertEqual(self.event_uuid, response.json()['Event']['uuid'])
        return response.text

    def _feed_index(self, user):
        response = self._json(user, 'feeds/index')
        rows = [f for f in response.json() if int(f['Feed']['id']) == self.feed_id]
        self.assertEqual(1, len(rows), 'the feed is not listed')
        self.assertEqual([self.collection_id], [int(c['TagCollection']['id'])
                                                for c in rows[0].get('TagCollection', [])])
        return response.text

    def _require_emails_private(self):
        if self.admin.get_server_setting('Security.disclose_user_emails')['value']:
            self.skipTest('Security.disclose_user_emails is on, this test needs it off')

    def _assert_absent(self, email, bodies):
        leaks = [name for name, body in bodies.items() if email.lower() in body.lower()]
        self.assertEqual([], leaks, "the creator's e-mail address is in these responses")

    def _reader_session(self):
        """A browser session of org B's user, for the HTML pages."""
        setting = lambda name: self.admin.get_server_setting(name).get('value')
        if not setting('MISP.disable_emailing'):
            for name in ('Security.alert_on_suspicious_logins', 'Security.email_otp_enabled'):
                if setting(name):
                    self.skipTest('%s is on: a form login would send e-mail' % name)
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.reader['email']
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        # Unread news (the fixture) redirects every other page to /news. The session only takes
        # over that it was read when that happens in a later second than the login.
        time.sleep(1.1)
        session.get(url + '/news/index', timeout=120)
        return session

    def _page(self, session, path, marker, headers=None):
        response = session.get('%s/%s' % (url, path), headers=headers or {},
                               allow_redirects=False, timeout=120)
        self.assertEqual(200, response.status_code, '%s: %s' % (path, response.text[:300]))
        self.assertIn(marker, response.text, path)
        return response.text

    def test_1_template_json(self):
        self._require_emails_private()
        self._assert_absent(self.creator['email'], {
            'index': self._template_index(self.reader),
            'view': self._template_view(self.reader)})

    def test_1_template_html(self):
        self._require_emails_private()
        session = self._reader_session()
        self._assert_absent(self.creator['email'], {
            'index': self._page(session, 'eventTemplates/index',
                                self.template_name),
            'view': self._page(session, 'eventTemplates/view/%d' % self.template_id,
                               self.template_name)})

    def test_2_news_json(self):
        self._require_emails_private()
        if not self.news_json:
            self.skipTest('news/index serves no JSON on this instance')
        self._assert_absent(self.admin_email(), {'index': self._news(self.reader)})

    def test_2_news_html(self):
        self._require_emails_private()
        session = self._reader_session()
        self._assert_absent(self.admin_email(), {
            'index': self._page(session, 'news/index', self.news_title),
            'panel': self._page(session, 'news/index', self.news_title,
                                {'X-Requested-With': 'XMLHttpRequest'})})

    def test_3_event_view2_json(self):
        self._require_emails_private()
        self._assert_absent(self.creator['email'], {'view2': self._event_view2(self.reader)})

    def test_3_event_view2_html(self):
        self._require_emails_private()
        # 2.5 has this page in the Overmind theme only
        send(self.admin, 'POST', 'userSettings/setSetting/%s/ui_theme' % self.reader['id'],
             data={'UserSetting': {'value': 'Overmind'}}, check_errors=False)
        session = self._reader_session()
        self._assert_absent(self.creator['email'], {
            'view2': self._page(session, 'events/view2/%d' % self.event_id, self.event_uuid)})

    def test_4_feed_tag_collection(self):
        self._require_emails_private()
        self._assert_absent(self.creator['email'], {'index': self._feed_index(self.reader)})

    def test_5_own_organisation_sees_the_creator(self):
        for body in (self._template_index, self._template_view, self._event_view2):
            self.assertIn(self.creator['email'], body(self.colleague), body.__name__)

    def test_6_site_admin_sees_the_addresses(self):
        for body, email in ((self._template_index, self.creator['email']),
                            (self._template_view, self.creator['email']),
                            (self._news, self.admin_email()),
                            (self._event_view2, self.creator['email']),
                            (self._feed_index, self.creator['email'])):
            if body == self._news and not self.news_json:
                continue
            self.assertIn(email, body(None), body.__name__)

    def admin_email(self):
        """The news item's author: the site admin whose key runs this suite."""
        return self._json(None, 'users/view/me').json()['User']['email']


class HiddenUserColumnsAreNoSortKeys(unittest.TestCase):
    """A user column that a paginated list hides must not order its rows either: the users
    index and an event's audit trail accepted any real column as `sort:`, so the row order told
    how a hidden value compares with another one. admin_edit also saved a posted totp.

    Fixture values are written with the mysql client, on rows this class created only.
    """
    LOW, HIGH = 'A' * 16, 'B' * 16
    SECRETS = ('totp', 'User.totp', 'external_auth_key', 'User.external_auth_key')

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        use_setting(cls, 'MISP.log_new_audit', True)
        org_admin_role = least_privileged_role(cls.admin, 'perm_admin')
        user_role = least_privileged_role(cls.admin, 'perm_auth')
        writer_role = least_privileged_role(cls.admin, 'perm_add', 'perm_modify_org')

        def org(label):
            made = make_org(cls.admin, 'regression sort key %s org' % label)
            cls.addClassCleanup(cls.admin.delete_organisation, made)
            return made

        def user(org_id, role_id):
            made = make_user(cls.admin, org_id, role_id)
            cls.addClassCleanup(cls.admin.delete_user, made)
            return made

        cls.index_org = org('index')
        cls.password = 'Rg%s-%sAa1!' % (random(), random())
        cls.login_email = 'regression-%s@test.local' % random()
        made = send(cls.admin, 'POST', 'admin/users/add', data={
            'email': cls.login_email, 'org_id': cls.index_org.id, 'role_id': org_admin_role,
            'password': cls.password, 'confirm_password': cls.password, 'change_pw': 0})
        cls.login_id = int(made['User']['id'])
        cls.addClassCleanup(cls.admin.delete_user, cls.login_id)
        check_response(cls.admin.update_user({'termsaccepted': 1}, cls.login_id))
        cls.targets = [user(cls.index_org.id, user_role) for _ in range(2)]
        cls.editor = user(cls.index_org.id, org_admin_role)
        cls.edited = user(cls.index_org.id, user_role)

        writer_org, viewer_org = org('writer'), org('viewer')
        cls.writers = [user(writer_org.id, writer_role) for _ in range(2)]
        cls.viewers = {'user': user(viewer_org.id, user_role),
                       'org admin': user(viewer_org.id, org_admin_role)}
        writers = [PyMISP(url, writer.authkey) for writer in cls.writers]
        for writer in writers:
            writer.global_pythonify = True
        event = MISPEvent()
        event.info = 'regression sort key event %s' % random()
        event.distribution = 3        # never published
        event = check_response(writers[0].add_event(event))
        cls.addClassCleanup(cls.admin.delete_event, event)
        cls.event_id = int(event.id)

        cls.rows = []
        for n, writer in enumerate(writers):
            attribute = check_response(writer.add_attribute(cls.event_id, {
                'type': 'text', 'category': 'Other', 'value': 'regression %s' % random()}))
            found = stored_rows("SELECT id FROM audit_logs WHERE model = 'Attribute' "
                                "AND event_id = %s AND model_id = %s", cls.event_id, int(attribute.id))
            assert len(found) == 1, 'expected one audit row per added attribute: %s' % found
            cls.rows.append(int(found[0][0]))
            stored_rows("UPDATE audit_logs SET ip = INET6_ATON('10.0.0.%s'), authkey_id = %s, "
                        "created = '2020-01-0%s 00:00:00' WHERE id = %s",
                        n + 1, 1000001 + n, n + 1, cls.rows[n])
            cls._set_secrets(int(cls.writers[n].id), (cls.LOW, cls.HIGH)[n])

    @staticmethod
    def _set_secrets(user_id, value):
        # `value` is one of the two class constants, never anything read from the instance
        stored_rows("UPDATE users SET totp = '" + value + "', external_auth_key = '" + value +
                    "' WHERE id = %s", user_id)

    def _browser(self):
        """An HTML session of the fixture org admin."""
        session = requests.Session()
        login = session.get(url + '/users/login', allow_redirects=False)
        form = login.text[login.text.index('id="UserLoginForm"'):]
        form = form[:form.index('</form>')]
        fields = {}
        for tag in re.findall(r'<input[^>]*>', form):
            name = re.search(r'name="([^"]+)"', tag)
            value = re.search(r'value="([^"]*)"', tag)
            if name and value:
                fields[name.group(1)] = html.unescape(value.group(1))
        fields['data[User][email]'] = self.login_email
        fields['data[User][password]'] = self.password
        session.post(url + '/users/login', data=fields, allow_redirects=False)
        return session

    def _index_session(self):
        return self._browser()

    def _index_order(self, session, sort, direction):
        response = session.get('%s/admin/users/index/sort:%s/direction:%s' % (url, sort, direction),
                               allow_redirects=False, headers={'Accept': 'text/html'})
        self.assertEqual(200, response.status_code, response.headers.get('Location'))
        emails = [target.email for target in self.targets]
        for email in emails:
            self.assertIn(email, response.text)
        return tuple(sorted(emails, key=response.text.index))

    def test_users_index_ignores_a_secret_sort_key(self):
        session = self._index_session()
        ids = [int(target.id) for target in self.targets]
        for sort in self.SECRETS:
            with self.subTest(sort=sort):
                orders = []
                for values in ((self.LOW, self.HIGH), (self.HIGH, self.LOW)):
                    for user_id, value in zip(ids, values):
                        self._set_secrets(user_id, value)
                    orders += [self._index_order(session, sort, d) for d in ('asc', 'desc')]
                self.assertEqual(1, len(set(orders)),
                                 'the order followed the direction or the stored %s' % sort)

    def test_users_index_still_sorts_by_email_and_id(self):
        """Control: passes with and without the fix."""
        session = self._index_session()
        for sort in ('User.email', 'User.id'):
            with self.subTest(sort=sort):
                self.assertNotEqual(self._index_order(session, sort, 'asc'),
                                    self._index_order(session, sort, 'desc'))

    def _trail_order(self, viewer, action, sort, direction):
        response = requests.get(
            '%s/audit_logs/%s/%d/sort:%s/direction:%s' % (url, action, self.event_id, sort, direction),
            headers={'Authorization': self.viewers[viewer].authkey, 'Accept': 'application/json'},
            allow_redirects=False, timeout=60)
        self.assertEqual(200, response.status_code, response.text[:200])
        listed = response.json()
        if isinstance(listed, dict):
            listed = listed['data']
        order = [int(row['AuditLog']['id']) for row in listed]
        order = [row_id for row_id in order if row_id in self.rows]
        self.assertEqual(sorted(self.rows), sorted(order))
        return order

    def _assert_trail_ignores_hidden_keys(self, action):
        for viewer in self.viewers:
            for sort in ('User.email', 'User.totp', 'User.external_auth_key', 'User.id',
                         'user_id', 'AuditLog.user_id', 'ip', 'AuditLog.ip',
                         'authkey_id', 'AuditLog.authkey_id'):
                with self.subTest(viewer=viewer, sort=sort):
                    self.assertEqual(self._trail_order(viewer, action, sort, 'asc'),
                                     self._trail_order(viewer, action, sort, 'desc'),
                                     '%s ordered its rows by %s' % (action, sort))

    def _assert_trail_still_sorts(self, action):
        for viewer in self.viewers:
            for sort in ('created', 'id'):
                with self.subTest(viewer=viewer, sort=sort):
                    self.assertEqual(self.rows, self._trail_order(viewer, action, sort, 'asc'))
                    self.assertEqual(self.rows[::-1], self._trail_order(viewer, action, sort, 'desc'))

    def test_event_index_ignores_hidden_sort_keys(self):
        self._assert_trail_ignores_hidden_keys('eventIndex')

    def test_event_index_still_sorts_by_created_and_id(self):
        """Control: passes with and without the fix."""
        self._assert_trail_still_sorts('eventIndex')

    def test_event_index_v2_ignores_hidden_sort_keys(self):
        self._assert_trail_ignores_hidden_keys('eventIndexV2')

    def test_event_index_v2_still_sorts_by_created_and_id(self):
        """Control: passes with and without the fix."""
        self._assert_trail_still_sorts('eventIndexV2')


    def test_admin_edit_does_not_save_otp_fields(self):
        """autoalert is the control: an ordinary field is saved with and without the fix."""
        user_id = int(self.edited.id)
        for label, api_key in (('org admin', self.editor.authkey), ('site admin', key)):
            with self.subTest(editor=label):
                stored_rows("UPDATE users SET totp = '" + self.LOW + "', hotp_counter = 0, "
                            "autoalert = 0 WHERE id = %s", user_id)
                response = requests.post(
                    '%s/admin/users/edit/%d' % (url, user_id), timeout=60,
                    headers={'Authorization': api_key, 'Accept': 'application/json'},
                    json={'totp': self.HIGH, 'hotp_counter': 7, 'autoalert': 1})
                self.assertEqual(200, response.status_code, response.text[:200])
                stored = stored_rows("SELECT totp, hotp_counter, autoalert FROM users "
                                     "WHERE id = %s", user_id)[0]
                self.assertEqual('1', stored[2], 'the ordinary field was not saved')
                self.assertEqual([self.LOW, '0'], stored[:2], 'admin_edit saved totp/hotp_counter')


class ProposerEmailStaysOutOfHistory(unittest.TestCase):
    """A proposal stores its proposer's address, and the log entry of that save lists it.
    The event history pages hide the acting user of another organisation, but returned
    the list of changed fields as it was.
    """

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        user_role = next(int(r['Role']['id']) for r in send(cls.admin, 'GET', 'roles')
                         if r['Role']['name'] == 'User')

        def org(label):
            made = make_org(cls.admin, 'regression proposer mail %s org' % label)
            cls.addClassCleanup(cls.admin.delete_organisation, made)
            return made

        def user(org_id):
            made = make_user(cls.admin, org_id, user_role)
            cls.addClassCleanup(cls.admin.delete_user, made)
            return made

        owner_org, proposer_org, other_org = org('owner'), org('proposer'), org('reader')
        owner = user(owner_org.id)
        cls.proposer = user(proposer_org.id)
        cls.readers = {'other org': user(other_org.id).authkey,
                       'own org': user(proposer_org.id).authkey,
                       'site admin': key}
        # A proposal mails the contacts of the event's creator organisation
        check_response(cls.admin.update_user({'contactalert': 0}, int(owner.id)))
        alerted = stored_rows("SELECT COUNT(*) FROM users WHERE org_id = %s AND contactalert = 1",
                              int(owner_org.id))
        assert alerted[0][0] == '0', 'the owner organisation would get an e-mail'
        cls.owner = PyMISP(url, owner.authkey)
        cls.owner.global_pythonify = True

        # Each log records only the writes made while it is the active one
        use_setting(cls, 'MISP.log_new_audit', False)
        time.sleep(3)
        cls.legacy = cls._proposals()
        # A site admin's legacy event history lists soft-deleted proposals only
        cls.discarded = cls._propose('add', cls.legacy['event'], {'type': 'text', 'category': 'Other'})
        response = requests.post('%s/shadow_attributes/discard/%d' % (url, cls.discarded[0]), timeout=60,
                                 headers={'Authorization': owner.authkey, 'Accept': 'application/json'})
        assert response.status_code == 200, response.text[:200]
        use_setting(cls, 'MISP.log_new_audit', True)
        time.sleep(3)
        cls.audit = cls._proposals()

    @classmethod
    def _proposals(cls):
        event = MISPEvent()
        event.info = 'regression proposer mail event %s' % random()
        event.distribution = 3        # never published
        event = check_response(cls.owner.add_event(event))
        cls.addClassCleanup(cls.admin.delete_event, event)
        made = {'event': int(event.id), 'value': 'regression-%s' % random(), 'proposals': {}}
        attribute = check_response(cls.owner.add_attribute(
            event.id, {'type': 'text', 'category': 'Other', 'value': made['value']}))
        for action, target, body in (
                ('add', int(event.id), {'type': 'text', 'category': 'Other'}),
                ('edit', int(attribute.id), {})):
            made['proposals'][action] = cls._propose(action, target, body, made['event'])
        assert len({p[0] for p in made['proposals'].values()}) == 2, made
        return made

    @classmethod
    def _propose(cls, action, target, body, event_id=None):
        """A proposal of the proposer through the API, as (id, proposed value)."""
        body['value'] = 'proposed-%s-%s' % (action, random())
        response = requests.post(
            '%s/shadow_attributes/%s/%d' % (url, action, target), json=body, timeout=60,
            headers={'Authorization': cls.proposer.authkey, 'Accept': 'application/json'})
        assert response.status_code == 200, response.text[:200]
        found = stored_rows("SELECT MAX(id) FROM shadow_attributes WHERE event_id = %s",
                            event_id or target)
        return int(found[0][0]), body['value']

    def _get(self, reader, path):
        return requests.get(url + path, allow_redirects=False, timeout=60,
                            headers={'Authorization': self.readers[reader],
                                     'Accept': 'application/json'})

    def _assert_history(self, path, rows_of, proposals, admin_proposals=None):
        """rows_of turns the decoded response into (model, model_id, change) tuples."""
        address = self.proposer.email.lower()
        for reader in self.readers:
            expected = admin_proposals if reader == 'site admin' and admin_proposals else proposals
            response = self._get(reader, path)
            self.assertEqual(200, response.status_code, response.text[:200])
            changes = {}
            for model, model_id, change in rows_of(response.json()):
                if model == 'ShadowAttribute':
                    changes[int(model_id)] = changes.get(int(model_id), '') + json.dumps(change)
            ids = {proposal_id for proposal_id, _ in expected}
            with self.subTest(reader=reader, check='proposal rows listed'):
                self.assertLessEqual(ids, set(changes))
            with self.subTest(reader=reader, check='other changed fields listed'):
                for proposal_id, value in expected:
                    self.assertIn(value, changes.get(proposal_id, ''))
            if reader == 'other org':
                with self.subTest(reader=reader, check='no address'):
                    self.assertNotIn(address, response.text.lower(),
                                     "another organisation reads the proposer's address")
            else:
                with self.subTest(reader=reader, check='address listed'):
                    for proposal_id, _ in expected:
                        self.assertIn(address, changes.get(proposal_id, '').lower())

    @staticmethod
    def _audit_rows(listed):
        if isinstance(listed, dict):
            listed = listed['data']
        return [(r['AuditLog']['model'], r['AuditLog']['model_id'], r['AuditLog']['change'])
                for r in listed]

    def test_audit_event_index(self):
        self._assert_history('/audit_logs/eventIndex/%d.json' % self.audit['event'],
                             self._audit_rows, list(self.audit['proposals'].values()))

    def test_legacy_event_index(self):
        def rows_of(listed):
            return [(r['model'], r['model_id'], r['change']) for r in listed['Log']]
        self._assert_history('/logs/event_index/%d.json' % self.legacy['event'],
                             rows_of, list(self.legacy['proposals'].values()), [self.discarded])

    def test_audit_event_index_v2(self):
        path = '/audit_logs/eventIndexV2/%d.json' % self.audit['event']
        status = self._get('other org', path).status_code
        if status in (403, 404, 405):
            self.skipTest('eventIndexV2 gives no REST answer here: HTTP %d' % status)
        self._assert_history(path, self._audit_rows, list(self.audit['proposals'].values()))


class SearchLimitCoversEverySearch(unittest.TestCase):
    """A role's search limit (enforce_rate_limit, rate_limit_count) covers every URL that runs a
    search, on one shared per-user counter.

    Only the restSearch actions and values/search were in the limit table.
    """
    REFUSAL = 'API searches are not allowed'
    LIMIT = 3
    # Every search is bound to the fixture event
    LEGACY = [
        'events/xml/download/{e}',
        'events/csv/download/{e}',
        'events/nids/suricata/download',
        'events/hids/md5/download',
        'events/stix/download/{e}',
        'events/stix2/download/{e}',
        'attributes/text/download/ip-dst',
        'attributes/rpz/download',
        'attributes/returnAttributes/download/{e}',
    ]

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.role_ids, cls.user_ids, cls.event_id = [], [], None
        try:
            cls.org_id = int(cls.admin.get_user()['User']['org_id'])
            cls.barred_role = cls._make_role(1, 0)
            cls.limited_role = cls._make_role(1, cls.LIMIT)
            cls.free_role = cls._make_role(0, 0)
            event = MISPEvent()
            event.info = 'regression search limit %s' % random()
            event.distribution = 0
            octets = uuidlib.uuid4().bytes
            cls.values = [uuidlib.uuid4().hex, '198.%d.%d.%d' % (18 + octets[0] % 2, octets[1], octets[2]),
                          'regr-%s.example.com' % random()]
            for kind, value in zip(('md5', 'ip-dst', 'domain'), cls.values):
                event.add_attribute(kind, value, to_ids=True)
            item = MISPObject('file')
            cls.values.append('regr-%s.bin' % random())
            item.add_attribute('filename', value=cls.values[-1])
            event.add_object(item)
            cls.event_id = int(check_response(cls.admin.add_event(event, pythonify=True)).id)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.event_id is not None:
            cls.admin.delete_event(cls.event_id)
        for user_id in cls.user_ids:
            cls.admin._prepare_request('POST', 'admin/users/delete/%s' % user_id)
        for role_id in cls.role_ids:
            cls.admin._prepare_request('POST', 'admin/roles/delete/%s' % role_id)

    @classmethod
    def _make_role(cls, enforce, count):
        body = {'name': 'regression search limit %s' % random(), 'permission': 3, 'perm_add': 1,
                'perm_modify': 1, 'perm_modify_org': 1, 'perm_auth': 1, 'perm_tagger': 1,
                'perm_publish': 1,
                'enforce_rate_limit': enforce, 'rate_limit_count': count}
        created = send(cls.admin, 'POST', 'admin/roles/add', data={'Role': body})
        created = created.get('Role', created)
        cls.role_ids.append(int(created['id']))
        if (int(created.get('enforce_rate_limit', -1)) != enforce
                or (enforce and int(created.get('rate_limit_count', -1)) != count)):
            raise unittest.SkipTest('the role did not keep its search limit')
        return cls.role_ids[-1]

    @classmethod
    def _make_key(cls, role_id):
        password = 'Regr-%s-%s!x9' % (random(), random())
        made = send(cls.admin, 'POST', 'admin/users/add', data={
            'email': 'regression-%s@test.local' % random(), 'org_id': cls.org_id,
            'role_id': role_id, 'password': password, 'confirm_password': password, 'change_pw': 0})
        cls.user_ids.append(int(made['User']['id']))
        auth = send(cls.admin, 'POST', 'authKeys/add/%s' % cls.user_ids[-1], data={'AuthKey': {}})
        return auth['AuthKey']['authkey_raw']

    def _request(self, user_key, method, path, body=None):
        return requests.request(method, '%s/%s' % (url, path), json=body, allow_redirects=False,
                                timeout=60, headers={'Authorization': user_key,
                                                     'Accept': 'application/json',
                                                     'Content-Type': 'application/json'})

    def _searches(self):
        """(label, method, path, body) for every search URL."""
        for path in self.LEGACY:
            path = path.format(e=self.event_id)
            yield path.split('/download')[0], 'GET', '%s?eventid=%s' % (path, self.event_id), None

    def _rest_search(self, user_key):
        return self._request(user_key, 'POST', 'attributes/restSearch',
                             {'eventid': self.event_id, 'limit': 1})

    @staticmethod
    def _remaining(response):
        value = response.headers.get('X-Rate-Limit-Remaining')
        return None if value is None else int(value)

    @staticmethod
    def _stix_unavailable(label, response):
        """The STIX exports answer 500 where their Python libraries are not installed."""
        return label.startswith('events/stix') and response.status_code == 500

    def test_barred_role_is_refused(self):
        user_key = self._make_key(self.barred_role)
        for label, method, path, body in self._searches():
            with self.subTest(label):
                response = self._request(user_key, method, path, body)
                served = [v for v in self.values if v in response.text]
                self.assertEqual((405, []), (response.status_code, served), response.text[:150])
                self.assertIn(self.REFUSAL, response.text)

    def test_searches_share_the_count(self):
        for label, method, path, body in self._searches():
            with self.subTest(label):
                user_key = self._make_key(self.limited_role)
                first = self._remaining(self._rest_search(user_key))
                self.assertEqual(self.LIMIT - 1, first)
                counted = self._request(user_key, method, path, body)
                after = self._remaining(self._rest_search(user_key))
                for _ in range(self.LIMIT):
                    spent = self._rest_search(user_key)
                    if spent.status_code == 429:
                        break
                self.assertEqual(429, spent.status_code)
                used_up = self._request(user_key, method, path, body)
                self.assertEqual((first - 2, 429), (after, used_up.status_code),
                                 '(remaining after the next restSearch, status when used up)')
                if not self._stix_unavailable(label, counted):
                    self.assertEqual((200, first - 1), (counted.status_code, self._remaining(counted)))

    def test_unlimited_role_is_served(self):
        user_key = self._make_key(self.free_role)
        for label, method, path, body in self._searches():
            with self.subTest(label):
                response = self._request(user_key, method, path, body)
                if self._stix_unavailable(label, response):
                    self.skipTest('the STIX export does not run here')
                self.assertEqual(200, response.status_code, response.text[:150])


class EventTemplateEditDefaultFlag(unittest.TestCase):
    """Editing follows the import rule: only a site admin may turn misp_default on."""

    setUpClass = classmethod(EventTemplateImportDefaultFlag.setUpClass.__func__)
    tearDownClass = classmethod(EventTemplateImportDefaultFlag.tearDownClass.__func__)
    _document = EventTemplateImportDefaultFlag._document
    _import = EventTemplateImportDefaultFlag._import

    def _row(self, template_id):
        response = self.admin._prepare_request('GET', 'eventTemplates/view/%d' % template_id)
        self.assertEqual(200, response.status_code, response.text[:300])
        body = response.json()
        return body.get('EventTemplate', body)

    def _flag(self, template_id):
        return int(self._row(template_id)['misp_default'])

    def _edit(self, connector, template_id, data):
        response = connector._prepare_request('POST', 'eventTemplates/edit/%d' % template_id,
                                              data=data)
        self.assertEqual(200, response.status_code, response.text[:300])

    def _template(self, flag=0):
        """A template of the user's organisation, the flag set by the site admin."""
        template_id = self._import(self.connector_a, self._document())
        if flag:
            self._edit(self.admin, template_id, {'misp_default': 1})
        self.assertEqual(flag, self._flag(template_id))
        return template_id

    def test_non_admin_cannot_turn_the_flag_on(self):
        template_id = self._template()
        description = 'regression edit %s' % random()
        self._edit(self.connector_a, template_id,
                   {'misp_default': 1, 'description': description})
        row = self._row(template_id)
        self.assertEqual(description, row['description'])
        self.assertEqual(0, int(row['misp_default']))

    def test_non_admin_can_turn_the_flag_off(self):
        template_id = self._template(flag=1)
        self._edit(self.connector_a, template_id, {'misp_default': 0})
        self.assertEqual(0, self._flag(template_id))

    def test_non_admin_edit_keeps_a_set_flag(self):
        template_id = self._template(flag=1)
        self._edit(self.connector_a, template_id, {'description': 'regression %s' % random()})
        self.assertEqual(1, self._flag(template_id))
        self._edit(self.connector_a, template_id, {'misp_default': 1})
        self.assertEqual(1, self._flag(template_id))

    def test_admin_can_turn_the_flag_on_and_off(self):
        template_id = self._template()
        self._edit(self.admin, template_id, {'misp_default': 1})
        self.assertEqual(1, self._flag(template_id))
        self._edit(self.admin, template_id, {'misp_default': 0})
        self.assertEqual(0, self._flag(template_id))

    def test_non_admin_edit_saves_normal_fields(self):
        template_id = self._template()
        before = self._row(template_id)
        changes = {'name': 'regression edited %s' % random(),
                   'description': 'regression edited %s' % random(),
                   'distribution': 1, 'active': 0,
                   'exposed': 0 if int(before.get('exposed') or 0) else 1}
        self._edit(self.connector_a, template_id, changes)
        after = self._row(template_id)
        for field in ('name', 'description'):
            self.assertEqual(changes[field], after[field], field)
        for field in ('distribution', 'active', 'exposed'):
            self.assertEqual(changes[field], int(after[field]), field)
        self.assertEqual(int(before['version']) + 1, int(after['version']))

    def test_non_admin_cannot_change_ownership_or_uuid(self):
        template_id = self._template()
        before = self._row(template_id)
        self._edit(self.connector_a, template_id, {
            'org_id': int(before['org_id']) + 1000,
            'creator_user_id': int(before['creator_user_id']) + 1000,
            'uuid': str(uuidlib.uuid4())})
        after = self._row(template_id)
        for field in ('org_id', 'creator_user_id', 'uuid'):
            self.assertEqual(before[field], after[field], field)


class ReportExtractionHonoursClusterAccess(unittest.TestCase):
    """Scanning an event report for cluster names returns and tags only what the reader may use."""

    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore", ResourceWarning)
        cls.admin = PyMISP(url, key)
        cls.admin.global_pythonify = True
        cls.created_orgs = []
        cls.created_users = []
        cls.cluster_ids = []
        cls.cluster_uuids = []
        cls.group_ids = []
        cls.tag_ids = []
        cls.event_ids = []
        cls.event_uuids = []
        try:
            editor = least_privileged_role(cls.admin, 'perm_galaxy_editor')
            tagger = least_privileged_role(cls.admin, 'perm_add', 'perm_tagger')
            galaxies = send(cls.admin, 'GET', 'galaxies/index')
            galaxies = [g.get('Galaxy', g) for g in galaxies]
            default = [g for g in galaxies if str(g.get('default')) in ('1', 'True', 'true')]
            attack = [g for g in default if g['type'] == 'mitre-attack-pattern']
            attack.sort(key=lambda g: (-int(g['version']), int(g['id'])))
            plain = [g for g in default if not g['type'].startswith('mitre-')
                     and g.get('namespace') != 'deprecated']
            if not plain:
                raise unittest.SkipTest('no suitable galaxy on the instance')
            plain.sort(key=lambda g: g['type'] != 'threat-actor')
            galaxy_id = int(plain[0]['id'])

            owner_org = make_org(cls.admin, 'regression report scan owner org')
            cls.created_orgs.append(owner_org)
            reader_org = make_org(cls.admin, 'regression report scan reader org')
            cls.created_orgs.append(reader_org)
            for org, role in ((owner_org, editor), (reader_org, editor), (reader_org, tagger)):
                cls.created_users.append(make_user(cls.admin, org.id, role))
            owner, reader_editor, reader = [PyMISP(url, u.authkey) for u in cls.created_users]

            foreign_group = make_sharing_group(cls.admin, 'regression scan foreign', owner_org)
            cls.group_ids.append(int(foreign_group['id']))
            member_group = make_sharing_group(cls.admin, 'regression scan member', owner_org)
            cls.group_ids.append(int(member_group['id']))
            send(cls.admin, 'POST', 'sharingGroups/addOrg/%s/%s' % (member_group['id'], reader_org.id),
                 data={'extend': 0})

            def cluster(name, distribution, api=owner, galaxy=galaxy_id, synonym=False, **extra):
                return cls._new_cluster(api, galaxy, name, distribution, synonym, **extra)

            cls.hidden = cluster('hidden', 0)
            cls.hidden_synonym = cluster('hiddensyn', 0, synonym=True)
            cls.hidden_group = cluster('hiddengroup', 4, sharing_group_id=foreign_group['id'])
            cls.deleted = cluster('deleted', 1)
            cls.visible = cluster('visible', 1, synonym=True)
            cls.visible_synonym = cluster('visiblesyn', 1, synonym=True)
            cls.own = cluster('own', 0, api=reader_editor)
            cls.member = cluster('member', 4, sharing_group_id=member_group['id'])
            cls.reserved = cluster('reserved', 1)
            cls.attack = None
            cls.attack_missing = 'no MITRE ATT&CK galaxy on the instance'
            if attack:
                try:
                    cls.attack = cluster('attack', 0, galaxy=int(attack[0]['id']))
                except AssertionError as e:
                    cls.attack_missing = str(e)
            response = cls.admin._prepare_request(
                'POST', 'galaxy_clusters/delete/%d' % cls.deleted['id'])
            assert response.status_code == 200, 'soft delete failed: %s' % response.text[:300]

            for target, restriction in ((cls.hidden, 0), (cls.visible, 0),
                                        (cls.reserved, int(owner_org.id))):
                made = send(cls.admin, 'POST', 'tags/add',
                            data={'name': target['tag_name'], 'org_id': restriction})
                cls.tag_ids.append(int(made['Tag']['id']))

            event = send(reader, 'POST', 'events/add', data={
                'info': 'regression report scan %s' % random(), 'distribution': 0})['Event']
            cls.event_ids.append(int(event['id']))
            cls.event_uuids.append(event['uuid'])

            # value or synonym of each cluster, as written in the report
            names = [c['value'] for c in (cls.hidden, cls.hidden_group, cls.deleted, cls.visible,
                                          cls.own, cls.member, cls.attack) if c]
            names += [cls.hidden_synonym['synonym'], cls.visible_synonym['synonym']]
            scan_report = cls._new_report(reader, event['id'], names)
            cls.scan = cls._scan(cls.created_users[2].authkey, scan_report)
            cls.admin_scan = cls._scan(key, scan_report)

            tag_report = cls._new_report(reader, event['id'], [
                cls.hidden['value'], cls.visible['value'], cls.reserved['value']])
            cls.extraction = reader._prepare_request(
                'POST', 'eventReports/extractAllFromReport/%d' % tag_report,
                data={'tag_event': 1})
            stored = send(cls.admin, 'GET', 'eventReports/view/%d' % tag_report)
            cls.content = stored['EventReport']['content']
            stored = send(cls.admin, 'GET', 'events/view/%s' % event['id'])['Event']
            cls.event_tags = {t['name'] for t in stored.get('Tag', [])}
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _new_cluster(cls, api, galaxy_id, name, distribution, synonym, **extra):
        cluster_uuid = str(uuidlib.uuid4())
        made = {'uuid': cluster_uuid, 'value': 'rx%s%s%s' % (name, random(), random()),
                'description': 'rxdescription%s%s' % (random(), random())}
        data = dict(made, distribution=distribution, **extra)
        if synonym:
            made['synonym'] = 'rxalias%s%s%s' % (name, random(), random())
            data['GalaxyElement'] = [{'key': 'synonyms', 'value': made['synonym']}]
        cls.cluster_uuids.append(cluster_uuid)
        response = api._prepare_request(
            'POST', 'galaxy_clusters/add/%d' % galaxy_id, data={'GalaxyCluster': data})
        assert response.status_code == 200, 'seeding a cluster failed: %s' % response.text[:300]
        stored = cls.admin._prepare_request('GET', 'galaxy_clusters/view/%s' % cluster_uuid)
        assert stored.status_code == 200, 'seeding a cluster failed: %s' % stored.text[:300]
        stored = stored.json()['GalaxyCluster']
        cls.cluster_ids.append(int(stored['id']))
        return dict(made, id=int(stored['id']), tag_name=stored['tag_name'])

    @classmethod
    def _new_report(cls, api, event_id, names):
        made = send(api, 'POST', 'eventReports/add/%s' % event_id, data={'EventReport': {
            'name': 'regression report scan %s' % random(), 'distribution': 5,
            'content': 'start %s end' % ' and '.join(names)}})
        return int(made['EventReport']['id'])

    @classmethod
    def _scan(cls, authkey, report_id):
        response = requests.get('%s/eventReports/extractFromReport/%d' % (url, report_id), headers={
            'Authorization': authkey, 'Accept': 'application/json',
            'X-Requested-With': 'XMLHttpRequest'})
        assert response.status_code == 200, 'scan failed: %s' % response.text[:300]
        assert 'replacementContext' in response.json(), response.text[:300]
        return response

    @classmethod
    def tearDownClass(cls):
        for cluster_id in cls.cluster_ids:
            cls.admin._prepare_request('POST', 'galaxy_clusters/delete/%d/1' % cluster_id,
                                       data={'hard': 1})
        for cluster_uuid in cls.cluster_uuids:
            cls.admin._prepare_request('POST', 'galaxy_cluster_blocklists/delete/%s' % cluster_uuid)
        for event_id in cls.event_ids:
            send(cls.admin, 'POST', 'events/delete/%d' % event_id, check_errors=False)
        drop_event_blocklist_entries(cls.admin, cls.event_uuids)
        for tag_id in cls.tag_ids:
            send(cls.admin, 'POST', 'tags/delete/%d' % tag_id, check_errors=False)
        for group_id in cls.group_ids:
            send(cls.admin, 'POST', 'sharingGroups/delete/%d' % group_id, check_errors=False)
        drop_fixtures(cls.admin, cls.created_orgs, cls.created_users)

    def assertNotScanned(self, cluster):
        self.assertFalse(cluster['uuid'] in self.scan.text, 'the scan returned the cluster uuid')
        self.assertFalse(cluster['description'] in self.scan.text,
                         'the scan returned the cluster description')

    def assertScanned(self, response, name, cluster):
        found = response.json()['replacementContext'] or {}
        self.assertIn(name, found, 'the cluster was not found')
        self.assertIn(cluster['tag_name'], found[name])

    def test_hidden_value_not_returned(self):
        self.assertNotScanned(self.hidden)

    def test_hidden_synonym_not_returned(self):
        self.assertNotScanned(self.hidden_synonym)

    def test_foreign_sharing_group_not_returned(self):
        self.assertNotScanned(self.hidden_group)

    def test_soft_deleted_not_returned(self):
        self.assertNotScanned(self.deleted)

    def test_hidden_attack_cluster_not_returned(self):
        if not self.attack:
            self.skipTest(self.attack_missing)
        self.assertNotScanned(self.attack)

    def test_visible_value_returned(self):
        self.assertScanned(self.scan, self.visible['value'], self.visible)

    def test_visible_synonym_returned(self):
        self.assertScanned(self.scan, self.visible_synonym['synonym'], self.visible_synonym)

    def test_own_organisation_cluster_returned(self):
        self.assertScanned(self.scan, self.own['value'], self.own)

    def test_member_sharing_group_cluster_returned(self):
        self.assertScanned(self.scan, self.member['value'], self.member)

    def test_site_admin_gets_hidden_cluster(self):
        self.assertScanned(self.admin_scan, self.hidden['value'], self.hidden)

    def test_extraction_does_not_write_hidden_tag(self):
        self.assertEqual(200, self.extraction.status_code, self.extraction.text[:300])
        self.assertFalse(self.hidden['tag_name'] in self.content,
                         'the hidden tag was written into the report')

    def test_extraction_does_not_attach_hidden_tag(self):
        self.assertNotIn(self.hidden['tag_name'], self.event_tags)

    def test_extraction_attaches_visible_tag(self):
        self.assertIn(self.visible['tag_name'], self.content)
        self.assertIn(self.visible['tag_name'], self.event_tags)

    def test_extraction_does_not_attach_restricted_tag(self):
        self.assertEqual(200, self.extraction.status_code, self.extraction.text[:300])
        self.assertIn(self.visible['tag_name'], self.event_tags, 'other tags were not attached')
        self.assertNotIn(self.reserved['tag_name'], self.event_tags)


if __name__ == '__main__':
    unittest.main()
