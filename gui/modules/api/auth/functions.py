from shared import debugException, debugEndpoint, stripDictVals, showError
from database import startSession, DummySession, dSIPUser
from sqlalchemy import exc as sql_exceptions
from werkzeug import exceptions as http_exceptions
from flask import request
import settings
import datetime
from util.security import AES_CTR


# The roles upstream's GUI knows. Anything else is refused on write and
# ignored on read, so a typo can't silently grant or drop access.
KNOWN_ROLES = ('dsip_admin', 'dsip_engineer', 'dsip_guest')


def _roleNames(roles):
    """Role names from a request value: list/tuple/set, comma string, or a
    dict of {role: enabled} (only truthy values count)."""
    if roles is None:
        return []
    if isinstance(roles, str):
        return [r.strip() for r in roles.split(',') if r.strip()]
    if isinstance(roles, (list, tuple, set)):
        return [str(r).strip() for r in roles if r is not None and str(r).strip()]
    if isinstance(roles, dict):
        return [str(k).strip() for k, v in roles.items() if v is True or v in (1, 'true', 'True')]
    raise ValueError('roles must be a list, a comma-separated string or a dict')


def formatRoleString(roles):
    """
    Normalize a roles request value into the comma-separated string stored
    in dsip_user.roles.

    :param roles:      list/tuple/set, comma string, or {role: bool} dict
    :type roles:       object
    :return:           comma-separated role string
    :rtype:            str
    :raises ValueError: on a role name that is not in KNOWN_ROLES
    """
    names = []
    for name in _roleNames(roles):
        if name not in KNOWN_ROLES:
            raise ValueError('unknown role: {}'.format(name))
        if name not in names:
            names.append(name)
    return ','.join(names)


def formatDomainString(domains):
    """Comma-separated domains string for dsip_user.domains (not validated)."""
    return ','.join(_roleNames(domains))


def parseRoleString(raw):
    """Known role names from a stored dsip_user.roles value."""
    if not raw:
        return []
    return [r for r in (part.strip() for part in str(raw).split(',')) if r in KNOWN_ROLES]


def lookupUserRoles(username):
    """Roles of a dsip_user, or None when there is no such user."""
    db = DummySession()
    try:
        db = startSession()
        user = db.query(dSIPUser).filter(dSIPUser.username == username).first()
        return None if user is None else parseRoleString(user.roles)
    finally:
        db.close()


def getUserRoles(username):
    """
    Look up a user's roles from the dsip_user table.

    :param username:    username to look up
    :type username:     str
    :return:            list of role names, or empty list if user not found
    :rtype:             list
    """
    db = DummySession()

    try:
        db = startSession()
        user = db.query(dSIPUser).filter(dSIPUser.username == username).first()
        if user is None:
            return []
        return parseRoleString(user.roles)
    finally:
        db.close()


def addDSIPUser(data=None):
    """
    Add or Update a group of carriers
    """

    db = DummySession()

    try:
        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        if data is not None:
            # Set the form variables to data parameter
            form = data
        else:
            form = stripDictVals(request.form.to_dict())

        username = form['username']
        password = AES_CTR.encrypt(form['password'])
        firstname = form['firstname']
        lastname = form['lastname']
        roles = formatRoleString(form.get('roles'))
        domains = formatDomainString(form.get('domains'))
        token = ''
        token_expiration = datetime.datetime.now()

        new_user = dSIPUser(firstname, lastname, username, password, roles, domains, token, token_expiration)
        db.add(new_user)
        db.flush()
        db.commit()

        return new_user

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        error = "http"
        db.rollback()
        db.flush()
        return showError(type=error)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()
