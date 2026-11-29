# make sure the generated source files are imported instead of the template ones
import sys

if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import datetime, hashlib, hmac, uuid
from functools import wraps
from flask import Blueprint, jsonify, session
from util.security import AES_CTR
from shared import debugEndpoint, StatusCodes, getRequestData, loginThrottled, loginFailed, loginFailsClear
from database import DummySession, startSession, dSIPUser
from modules.api.api_functions import showApiError, createApiResponse, api_security
from modules.api.auth.functions import addDSIPUser, formatRoleString, formatDomainString, getUserRoles, \
    parseRoleString
from util.ipc import STATE_SHMEM_NAME, getSharedMemoryDict
import settings

user = Blueprint('user', __name__)


def _userDataError(data, updating=False):
    """Why a create/update request can't be stored, or None.

    Refuses a username equal to the settings admin's (that name always
    logs in as dsip_admin through settings.py, so a dsip_user row with the
    same name would be a second password for it) and unknown roles."""
    if not isinstance(data, dict):
        return 'Request body must be an object'
    if 'username' in data or not updating:
        if not isinstance(data.get('username'), str) or not data.get('username').strip():
            return 'username is required'
        if data['username'] != data['username'].strip():
            return 'username must not start or end with spaces'
        if data['username'].lower() == str(settings.DSIP_USERNAME).strip().lower():
            return 'username is reserved'
    try:
        if 'roles' in data:
            formatRoleString(data.get('roles'))
        if 'domains' in data:
            formatDomainString(data.get('domains'))
    except ValueError as ex:
        return str(ex)
    return None


def _without_password(data):
    """Request data safe to echo back: never return the password."""
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if k != 'password'}



def users_admin_required(func):
    """
    Only admins may manage users through a GUI session, the Users page is admin only too.
    API token callers are already checked by api_security and keep full access like the rest of the API.

    GUI sessions carry their roles in session['user_groups'] (set at login
    and refreshed on every request from dsip_user).
    """
    @wraps(func)
    def wrapper(*args, **kwargs):
        if session.get('logged_in') and 'dsip_admin' not in set(session.get('user_groups', []) or []):
            return jsonify({'error': 'Forbidden', 'msg': 'You do not have permission to manage users'}), \
                StatusCodes.HTTP_FORBIDDEN
        return func(*args, **kwargs)
    return wrapper


# TODO: standardize response payloads using new createApiResponse()
#       marked for implementation in v0.74


@user.route('/api/v1/auth/login', methods=['POST'])
# @api_security
def login():
    # use a whitelist to avoid possible buffer overflow vulns or crashes
    VALID_REQUEST_DATA_ARGS = {"username": str, "password": str}

    # ensure requred args are provided
    REQUIRED_ARGS = {'username', 'password'}

    # defaults.. keep data returned separate from returned metadata
    response_payload = {'error': '', 'msg': '', 'kamreload': getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'], 'data': []}

    # One body for every failed login, so unknown users and wrong passwords
    # look the same, and never echo the request (it holds the password).
    invalid = ({'message': 'Invalid credentials'}, StatusCodes.HTTP_UNAUTHORIZED)

    db = DummySession()

    try:
        # no debugEndpoint() here: it logs the form/json body, i.e. the password

        # get request data
        request_data = getRequestData()
        if not isinstance(request_data, dict) \
                or not isinstance(request_data.get('username'), str) \
                or not isinstance(request_data.get('password'), str):
            return jsonify(invalid[0]), invalid[1]

        # same failed-login throttle as the GUI /login (same dsip_user passwords)
        username = request_data['username']
        if loginThrottled(username):
            return jsonify({'message': 'Too many failed logins, try again later'}), \
                StatusCodes.HTTP_TOO_MANY_REQUESTS

        def failed():
            loginFailed(username)
            return jsonify(invalid[0]), invalid[1]

        db = startSession()

        # Check for existing user
        existing_user = db.query(dSIPUser).filter(dSIPUser.username == username).first()
        if not existing_user or not existing_user.password:
            return failed()

        # Never log the stored, decrypted or provided password: stdout goes
        # to the dsiprouter journal. A corrupt or foreign-key ciphertext must
        # not reach showApiError()/debugException(), whose exception dump can
        # include the decrypted bytes. Compare fixed-length digests in
        # constant time so the password length doesn't leak either.
        try:
            stored = AES_CTR.decrypt(existing_user.password, decode=False)
            # inside the try too: a lone surrogate ("\ud800") fails to encode
            provided_hash = hashlib.sha256(request_data['password'].encode('utf-8')).digest()
        except Exception:
            return failed()
        stored_hash = hashlib.sha256(stored).digest()
        if not hmac.compare_digest(provided_hash, stored_hash):
            return failed()
        loginFailsClear(username)

        if (not existing_user.token) or (datetime.datetime.now() > existing_user.token_expiration):
            existing_user.token = uuid.uuid4()
            existing_user.token_expiration = datetime.datetime.now() + datetime.timedelta(days=1)
            db.commit()

        response_payload = {
            'message': 'Login successful',
            'token': existing_user.token,
            'expiration_date': existing_user.token_expiration
        }

        return jsonify(response_payload), StatusCodes.HTTP_OK

    except Exception as ex:
        return showApiError(ex)
    finally:
        db.close()


@user.route('/api/v1/auth/user', methods=['POST'])
@api_security
@users_admin_required
def createUser():
    # use a whitelist to avoid possible buffer overflow vulns or crashes
    VALID_REQUEST_DATA_ARGS = {"firstname": str, "lastname": str, "username": str, "password": str, "roles": dict,
                               "domains": dict}

    # ensure requred args are provided
    REQUIRED_ARGS = {'firstname', 'lastname', 'username', 'password', 'roles', 'domains'}

    # defaults.. keep data returned separate from returned metadata
    response_payload = {'error': '', 'msg': '', 'kamreload': getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'], 'data': []}

    db = DummySession()

    try:
        if (settings.DEBUG):
            debugEndpoint()

        # get request data
        request_data = getRequestData()
        problem = _userDataError(request_data)
        if problem:
            return jsonify({'error': 'Invalid Request', 'msg': problem}), StatusCodes.HTTP_BAD_REQUEST

        db = startSession()

        # Check for existing user
        existing_user = db.query(dSIPUser).filter(dSIPUser.username == request_data['username']).all()
        if (existing_user):
            response_payload = {'error': 'User Already Exists', 'data': _without_password(request_data)}
            return jsonify(response_payload), StatusCodes.HTTP_CONFLICT

        # If user does not exist proceed to creat the new user
        new_user = addDSIPUser(request_data)

        # sanity checks
        response_payload['data'] = {
            "message": 'User Created Successfully',
            'payload': _without_password(request_data)
        }

        return jsonify(response_payload), StatusCodes.HTTP_OK

    except Exception as ex:
        return showApiError(ex)
    finally:
        db.close()


@user.route('/api/v1/auth/user', methods=['GET'])
@api_security
@users_admin_required
def listUsers():
    # defaults.. keep data returned separate from returned metadata
    response_payload = {'error': '', 'msg': '', 'kamreload': getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'], 'data': []}

    db = DummySession()

    try:
        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        # Check for existing user
        user_list = db.query(dSIPUser).all()
        response_payload = []

        for the_user in user_list:
            response_payload.append(
                {
                    "id": the_user.id,
                    "username": the_user.username,
                    "firstname": the_user.firstname,
                    "lastname": the_user.lastname,
                    "roles": parseRoleString(the_user.roles),
                    "domains": []
                }
            )

        return jsonify(response_payload), StatusCodes.HTTP_OK

    except Exception as ex:
        return showApiError(ex)
    finally:
        db.close()


@user.route('/api/v1/auth/user/<int:id>', methods=['GET'])
@api_security
@users_admin_required
def getUser(id=None):
    # use a whitelist to avoid possible buffer overflow vulns or crashes
    # VALID_REQUEST_DATA_ARGS = {"firstname": str, "lastname": str, "username": str, "password": str, "roles": dict, "domains": dict}

    # ensure requred args are provided
    # REQUIRED_ARGS = {'firstname', 'lastname', 'username', 'password', 'roles', 'domains'}

    # defaults.. keep data returned separate from returned metadata
    response_payload = {'error': '', 'msg': '', 'kamreload': getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'], 'data': []}

    db = DummySession()

    try:
        if (settings.DEBUG):
            debugEndpoint()

        if id is None:
            response_payload = {'error': 'Invalid Request',
                                'msg': 'Invalid Request. You seem to be missing the ID parameter.'}
            return jsonify(response_payload), StatusCodes.HTTP_BAD_REQUEST

        db = startSession()

        # Check for existing user
        existing_user = db.query(dSIPUser).get(id)
        if (existing_user):
            response_payload = {
                "id": existing_user.id,
                "username": existing_user.username,
                "firstname": existing_user.firstname,
                "lastname": existing_user.lastname,
                "roles": parseRoleString(existing_user.roles),
                "domains": []
            }
            return jsonify(response_payload), StatusCodes.HTTP_OK

        else:
            response_payload = {'error': 'User Not Found', 'msg': 'User Not Found'}
            return jsonify(response_payload), StatusCodes.HTTP_NOT_FOUND

    except Exception as ex:
        return showApiError(ex)
    finally:
        db.close()


@user.route('/api/v1/auth/user/<int:id>', methods=['PUT'])
@api_security
@users_admin_required
def updateUser(id=None):
    # use a whitelist to avoid possible buffer overflow vulns or crashes
    VALID_REQUEST_DATA_ARGS = {"firstname": str, "lastname": str, "username": str, "password": str, "roles": dict,
                               "domains": dict}

    # ensure requred args are provided
    REQUIRED_ARGS = {'firstname', 'lastname', 'username', 'password', 'roles', 'domains'}

    # defaults.. keep data returned separate from returned metadata
    response_payload = {'error': '', 'msg': '', 'kamreload': getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'], 'data': []}

    db = DummySession()

    try:
        if (settings.DEBUG):
            debugEndpoint()

        if id is None:
            response_payload = {'error': 'Invalid Request',
                                'msg': 'Invalid Request. You seem to be missing the ID parameter.'}
            return jsonify(response_payload), StatusCodes.HTTP_BAD_REQUEST

        # get request data
        request_data = getRequestData()
        problem = _userDataError(request_data, updating=True)
        if problem:
            return jsonify({'error': 'Invalid Request', 'msg': problem}), StatusCodes.HTTP_BAD_REQUEST

        db = startSession()

        # Check for existing user
        existing_user = db.query(dSIPUser).get(id)
        if existing_user:

            existing_user.firstname = request_data.get('firstname', existing_user.firstname)
            existing_user.lastname = request_data.get('lastname', existing_user.lastname)
            existing_user.username = request_data.get('username', existing_user.username)
            # only update the password if one was provided
            if request_data.get('password'):
                existing_user.password = AES_CTR.encrypt(request_data['password'])
            # only change roles/domains when the request carries them: a PUT
            # without 'roles' used to wipe them, demoting an admin to no role
            if 'roles' in request_data:
                existing_user.roles = formatRoleString(request_data.get('roles'))
            if 'domains' in request_data:
                existing_user.domains = formatDomainString(request_data.get('domains'))
            db.commit()

            response_payload = {"message": 'User updated successfully', 'data': {
                "id": existing_user.id,
                "username": existing_user.username,
                "firstname": existing_user.firstname,
                "lastname": existing_user.lastname,
                "roles": parseRoleString(existing_user.roles),
                "domains": []
            }}

            return jsonify(response_payload), StatusCodes.HTTP_OK

        else:
            response_payload = {'error': 'User Not Found', 'msg': 'User Not Found'}
            return jsonify(response_payload), StatusCodes.HTTP_NOT_FOUND

    except Exception as ex:
        return showApiError(ex)
    finally:
        db.close()


@user.route('/api/v1/auth/user/<int:id>', methods=['DELETE'])
@api_security
@users_admin_required
def deleteUser(id=None):
    db = DummySession()

    try:
        if (settings.DEBUG):
            debugEndpoint()

        if id is None:
            response_payload = {'error': 'Invalid Request',
                                'msg': 'Invalid Request. You seem to be missing the ID parameter.'}
            return jsonify(response_payload), StatusCodes.HTTP_BAD_REQUEST

        db = startSession()

        # Check for existing user
        existing_user = db.query(dSIPUser).get(id)
        if existing_user:
            db.delete(existing_user)
            db.commit()
            response_payload = {"message": 'User deleted successfully'}
            return jsonify(response_payload), StatusCodes.HTTP_OK

        else:
            response_payload = {'error': 'User Not Found', 'msg': 'User Not Found'}
            return jsonify(response_payload), StatusCodes.HTTP_NOT_FOUND

    except Exception as ex:
        return showApiError(ex)
    finally:
        db.close()
