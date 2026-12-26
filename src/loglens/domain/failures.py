"""What kind of failure is this, in plain words: what happened, and what to look at first.

Three sources, the most exact one first: what the message itself says ("'NoneType' object has no
attribute 'items'"), the name of the exception, and, where neither is known, the default model
(``detection/failure_kind.py``), which learned the kinds from the source code of open programs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Kind:
    name: str
    title: str  # two or three words, for a list
    what: str  # one sentence
    look: str  # what to look at first


_K = [
    Kind("nothing", "Missing value", "The code used a value that is not there (null, None, nil or undefined).", "Where should this value have been set? Often an earlier call found nothing and nobody checked it."),
    Kind("refused", "Cannot connect", "The other side did not accept the connection.", "Is that program running, is the address and the port right, and does a firewall allow it?"),
    Kind("timeout", "Took too long", "An answer did not come in time.", "Is the other side slow or overloaded? Compare its response times before this, and the limit that is set."),
    Kind("dns", "Name not found", "The name of a server could not be turned into an address.", "Is the name spelled right, and does DNS work on this machine or in this container?"),
    Kind("tls", "Certificate problem", "The encrypted connection could not be set up.", "Has the certificate expired, is it for this name, and does this machine trust who issued it?"),
    Kind("login", "Login refused", "A login, a token or a key was not accepted.", "Is the password or token right, has it expired, or was it changed on the other side?"),
    Kind("permission", "Not allowed", "The program is not allowed to do this.", "Which user does it run as, and what are the rights of the file, port or resource?"),
    Kind("missing", "Not found", "A file, record or other thing is not there.", "Is the name or path right, and is it there on this machine or in this container?"),
    Kind("disk", "Disk problem", "Reading from or writing to the disk failed.", "Is the disk full, was it mounted read-only, or is it damaged?"),
    Kind("memory", "Out of memory", "There was not enough memory.", "What is the memory limit, and does the use grow over time (a leak) or jump with one request?"),
    Kind("crash", "Program crashed", "The program was stopped by the system because of a memory error or a signal.", "Look at the core dump or the last lines before it. If it was killed from outside, look for the memory limit."),
    Kind("duplicate", "Already there", "Something with the same key exists already.", "Was the same request sent twice, or does a step run again after a retry?"),
    Kind("constraint", "Data rule broken", "The database refused the data because of one of its rules.", "Which value breaks the rule? Look at the column that the message names."),
    Kind("lock", "Deadlock or lock", "Two operations blocked each other, or a lock was not free in time.", "Which transactions run at the same time? Do they touch the same rows in another order?"),
    Kind("parse", "Cannot read data", "The data is not in the form that the code expects.", "Look at the exact input. Often it is an error page instead of JSON, an empty answer or another encoding."),
    Kind("invalid", "Invalid value", "A value is outside of what is allowed.", "Where does this value come from: a user, another service or the configuration?"),
    Kind("type", "Wrong type", "A value has another type than the code expects.", "Look at where the value is made. Text that should be a number is the usual case."),
    Kind("range", "Outside of the list", "The code asked for a place in a list or text that does not exist.", "Is the list shorter or empty for this input?"),
    Kind("math", "Calculation error", "A number could not be calculated, such as a division by zero.", "Which divisor can be zero, or which number too big?"),
    Kind("config", "Configuration", "A setting is missing or wrong.", "Compare the settings and environment variables with those of a machine where it works."),
    Kind("install", "Missing part", "A library, module or class that the program needs is not there.", "Was it installed in this environment, and in the version that the program expects?"),
    Kind("version", "Versions do not fit", "Two parts of the system do not fit together.", "What was updated last?"),
    Kind("unsupported", "Not supported", "This is not implemented or not supported here.", "Look for the version or the option that supports it."),
    Kind("state", "Wrong moment", "Something was used at the wrong moment, such as a closed connection.", "Is it used after it was closed, or before it was started?"),
    Kind("check", "A check in the code failed", "The code checks here that something is true, and it was not.", "What was the value, and where does it come from? The mistake is often earlier than this line."),
    Kind("file", "File trouble", "The program could not read, write or delete a file or folder.", "Is the path right, may the user of the program use it, and is there space on the disk?"),
    Kind("limit", "Limit reached", "A limit was reached: too many requests, connections, files or too much space.", "Which limit is it, and what used it up? Look for something that is opened and never closed."),
    Kind("stopped", "Was interrupted", "The work was cancelled or interrupted before it was done.", "Was the program restarted, or did somebody or a time limit cancel it?"),
    Kind("connection", "Connection lost", "A connection broke while it was in use.", "Did the other side restart or run into its own limit? Look at its log at the same time."),
    Kind("unavailable", "Service unavailable", "Another service answered that it cannot work right now.", "Look at the log of that service at the same time."),
]  # fmt: skip
KINDS = {k.name: k for k in _K}

# By the name of the exception, in any language. The first that fits counts.
_CLASSES: list[tuple[str, str]] = [
    ("nothing", r"NullPointer|NullReference|NoneType|NilClass|NullValue|UnexpectedNull|ArgumentNull|NoSuchElement|EmptyResult|NullCheck"),
    ("refused", r"ConnectionRefused|ConnectException|ConnectError|ECONNREFUSED|NoRouteToHost|NewConnection|HostUnreachable|NetworkUnreachable|ConnectFail|NotConnected|ConnectionError|CommunicationsLinkFailure|BrokerNotAvailable|NoBrokers|NoNodeAvailable|NoHostAvailable"),
    ("dns", r"UnknownHost|gaierror|GAIError|NameResolution|ENOTFOUND|DnsError|DNSError|SocketGaiError|HostNotFound"),
    ("timeout", r"Timeout|TimedOut|DeadlineExceeded|ETIMEDOUT|ReadTimedOut|ConnectTimeout"),
    ("tls", r"SSL|TLS|Certificate|CertPath|Handshake|PKIX|KeyStore"),
    ("login", r"Authentic|Unauthori[sz]ed|InvalidCredential|BadCredential|InvalidToken|TokenExpired|ExpiredJwt|ExpiredToken|JWT|LoginException|InvalidPassword|SASL|InvalidSignature|SignatureVerif|InvalidGrant|NoCredentials|CredentialsProvider"),
    ("permission", r"Permission|AccessDenied|Forbidden|EACCES|EPERM|SecurityException|AccessControl|PrivilegedAction|NotAuthori[sz]ed|Authori[sz]ation"),
    ("memory", r"OutOfMemory|MemoryError|NoMemory|HeapSpace|StackOverflow|RecursionError|SystemStackError|InsufficientMemory|AllocationFail"),
    ("disk", r"DiskFull|NoSpace|ENOSPC|DiskSpace|ReadOnlyFile|EROFS|CorruptIndex|ChecksumException|DiskQuota|FileLockInterruption"),
    ("duplicate", r"DuplicateKey|UniqueViolation|AlreadyExists|RecordNotUnique|FileExists|EEXIST|EntityExists|Duplicate|UniqueConstraint"),
    ("lock", r"Deadlock|LockWait|LockTimeout|LockAcquisition|OptimisticLock|PessimisticLock|CannotAcquireLock|SerializationFailure|StaleObject|StaleElement|LockException|LockError|DatabaseLocked"),
    ("constraint", r"IntegrityError|ConstraintViolation|IntegrityConstraint|ForeignKey|NotNullViolation|DataIntegrity|CheckViolation|DbUpdate"),
    ("install", r"ModuleNotFound|ClassNotFound|NoClassDefFound|ImportError|MODULE_NOT_FOUND|LoadError|NoSuchMethodError|NoSuchFieldError|UnsatisfiedLink|DllNotFound|TypeLoad|FileLoad|MissingDependency|DistributionNotFound|PackageNotFound|ProviderNotFound|BadImageFormat|BeanDefinitionNotFound|NoSuchBean|UnsatisfiedDependency"),
    ("version", r"UnsupportedClassVersion|VersionConflict|IncompatibleClass|VersionMismatch|IncompatibleVersion|AbstractMethodError|SchemaMismatch|ContextualVersion"),
    ("unsupported", r"NotImplemented|UnsupportedOperation|NotSupported|Unsupported|MethodNotAllowed"),
    ("parse", r"Parse|JSONDecode|Json|JSON|Syntax|Unmarshal|Deseriali[sz]|MalformedInput|Malformed|UnicodeDecode|UnicodeEncode|Encoding|CharacterCoding|NumberFormat|FormatException|XmlException|YAML|Yaml|ScannerError|SAXException|MalformedURL|InvalidURI|URISyntax|DateTimeException|Decode|Unexpected(?:Token|Char|Eof|End)|InvalidProtocolBuffer|Marshal|Serializ|TemplateError|Lexer|Tokeniz|Grammar"),
    ("limit", r"TooMany|RateLimit|QuotaExceeded|Quota|Throttl|LimitExceeded|ResourceExhausted|RejectedExecution|BufferOverflow|RequestEntityTooLarge|PayloadTooLarge|MaxUploadSize|PoolExhausted|EMFILE|SizeLimit|TooLarge|TooLong|TooBig|QueueFull|Full$"),
    ("range", r"IndexOutOf|IndexError|OutOfBounds|OutOfRange|ArrayIndex|StringIndex|RangeError|BufferUnderflow"),
    ("math", r"Arithmetic|ZeroDivision|DivideByZero|DivisionByZero|Overflow|FloatingPoint|MathError|FloatDomain"),
    ("type", r"ClassCast|TypeError|InvalidCast|TypeMismatch|BadType|WrongType|IllegalType|TypeConversion|ConversionFail|ConversionExc|Conversion"),
    ("missing", r"FileNotFound|NotFound|NoSuchFile|ENOENT|NoSuch|DoesNotExist|KeyError|MissingResource|LookupError|DirectoryNotFound|NoSuchKey|NoSuchBucket|ObjectNotFound|NameError|NoMethodError|AttributeError|ReferenceError|Undefined|UnknownTable|UnknownIdentifier|KeyNotFound|Missing"),
    ("config", r"Config|Setting|InvalidOption|MissingProperty|ImproperlyConfigured|PropertyValue|Environment|BeanCreation|InitializationError|BadCommandLine|ArgumentParser|OptionParser|UsageError|CLIError|BadParameter"),
    ("unavailable", r"ServiceUnavailable|Unavailable|BadGateway|InternalServerError|ServerError|CircuitBreaker|CallNotPermitted|RemoteException|HTTPError|HttpServerError|ApiException|ApiError|APIError|RpcException|StatusRuntime|UpstreamError"),
    ("connection", r"ConnectionReset|ECONNRESET|BrokenPipe|EPIPE|ConnectionClosed|ConnectionLost|ConnectionAborted|EOF|SocketException|SocketError|ClientAbort|AsynchronousClose|RemoteDisconnected|ProtocolError|IncompleteRead|NetworkError|NetworkException|TransportException|OperationalError|DisconnectedClient|ChannelClosed|ClosedChannel|SessionExpired|StreamReset|IOError|IOException|OSError"),
    ("stopped", r"Interrupt|Cancel|Abort|Shutdown|Terminated|SystemExit|ThreadDeath"),
    ("state", r"IllegalState|InvalidOperation|InvalidState|ObjectDisposed|AlreadyClosed|Closed|ConcurrentModification|NotStarted|NotInitialized|Uninitialized|RuntimeStateError|LazyInitialization|StateError|NotOpen|NotReady"),
    ("check", r"^Assert(?:ion)?"),
    ("crash", r"SIGSEGV|SIGBUS|SIGABRT|SIGKILL|SIGILL|SIGFPE|Segmentation fault|use-after-free|heap-buffer|stack-buffer|AccessViolation|double-free|Illegal instruction|Bus error|Aborted"),
    ("invalid", r"IllegalArgument|InvalidArgument|ArgumentError|ArgumentException|ValueError|Validation|InvalidParameter|InvalidInput|BadRequest|Invalid|ArgumentOutOfRange|Precondition|VerifyException|DomainError|UnprocessableEntity|Illegal|Bad"),
]  # fmt: skip
_BY_CLASS = [(kind, re.compile(rule, re.IGNORECASE if kind in ("tls",) else 0)) for kind, rule in _CLASSES]  # fmt: skip
_GENERAL = {"IOError", "IOException", "OSError", "SocketException", "SocketError", "OperationalError", "SQLException", "Exception", "Error", "RuntimeException", "RuntimeError", "panic", "ConnectionError", "HTTPError", "InvalidOperationException", "IllegalStateException", "DbUpdateException", "NoMethodError", "AttributeError", "TypeError", "AssertionError", "ServletException", "ApiException", "InvalidArgumentException", "IllegalArgumentException", "ReferenceError", "ValueError", "KeyError"}  # fmt: skip

_Q = r"[\"'`‘’“”«»]?"
_W = r"[\w.$\[\]-]{1,120}"
# What the message itself says, with the part that a person wants to know. {0} is filled in.
_SAID: list[tuple[str, str, str]] = [
    ("nothing", rf"'NoneType' object has no attribute {_Q}({_W})", "Something is None here, and the code asks it for “{0}”."),
    ("nothing", r"'NoneType' object is not (subscriptable|iterable|callable)", "Something is None here, and the code uses it as if it had a value."),
    ("nothing", rf"[Cc]annot (?:read|set) propert(?:y|ies) (?:{_Q}({_W}){_Q} )?of (?:undefined|null)(?: \((?:reading|setting) {_Q}({_W}){_Q}\))?", "Something is undefined here, and the code asks it for “{0}”."),
    ("nothing", rf"(?:undefined|null) is not an object \(evaluating {_Q}([^'\n]{{1,80}})", "Something is undefined in “{0}”."),
    ("nothing", rf"undefined method [`']({_W}[?!]?)' for nil", "Something is nil here, and the code calls “{0}” on it."),
    ("nothing", rf"Call to a member function ({_W})\(\) on null", "Something is null here, and the code calls “{0}()” on it."),
    ("nothing", r"Cannot invoke \"([^\"\n]{1,160})\" because \"([^\"\n]{1,120})\" is null", "“{1}” is null here, and the code calls {0} on it."),
    ("nothing", r"invalid memory address or nil pointer dereference|Object reference not set|Null check operator used on a null|called `Option::unwrap\(\)` on a `None`|on an undefined value|null pointer", "A value that is needed here was never set."),
    ("nothing", rf"({_W}) is (?:undefined|null)$", "“{0}” is undefined here."),
    ("range", r"index out of range \[(-?\d+)\] with length (\d+)", "The code asked for place {0} of a list that has {1} entries."),
    ("range", r"[Ii]ndex (-?\d+) out of bounds for length (\d+)", "The code asked for place {0} of a list that has {1} entries."),
    ("range", r"the len is (\d+) but the index is (\d+)", "The code asked for place {1} of a list that has {0} entries."),
    ("range", r"(?:list|string|tuple|array) index out of range|Index was outside the bounds", "The list is shorter than the code expects."),
    ("math", r"division by zero|divide by zero|/ by zero|Division by zero", "The code divides by a number that is zero here."),
    ("install", rf"No module named {_Q}({_W})", "The Python package “{0}” is not installed in this environment."),
    ("install", rf"Cannot find (?:module|package) {_Q}([^'\"\n]{{1,160}})", "The package “{0}” is not installed, or the path is wrong."),
    ("install", r"error while loading shared libraries: ([\w.+-]{1,80})", "The system library {0} is not installed."),
    ("dns", rf"(?:getaddrinfo (?:ENOTFOUND|EAI_AGAIN) |[Cc]ould not resolve host:? {_Q}|UnknownHostException: |dial (?:tcp|udp): lookup |lookup (?=\S{{1,200}} on \S{{1,60}}:53)|failed to resolve {_Q}(?=[\w-]{{1,60}}\.[\w-]))({_W})", "The name “{0}” could not be turned into an address."),
    ("dns", r"[Nn]ame or service not known|[Tt]emporary failure in name resolution|no such host|nodename nor servname|[Nn]ame does not resolve", "The name of a server could not be turned into an address."),
    ("refused", r"ECONNREFUSED ([\w.:\[\]-]{4,80})|dial tcp ([\w.:\[\]-]{4,80}): connect: connection refused|[Cc]onnection to ([\w.:\[\]-]{4,80}) refused|connect to ([\w.:/\[\]-]{4,80}) (?:failed|refused)", "Nothing answers at {0}."),
    ("refused", r"[Cc]onnection refused|actively refused it|ECONNREFUSED|[Nn]o route to host|[Nn]etwork is unreachable", "Nothing answers at the address that the program calls."),
    ("limit", r"[Tt]oo many open files", "The program has too many files or connections open."),
    ("limit", r"too many (?:clients|connections)|remaining connection slots are reserved|[Mm]ax(?:imum)? (?:number of )?(?:client )?connections? reached", "The server accepts no more connections: all of them are in use."),
    ("limit", r"(?:pool|queue|backlog|buffer) (?:is |has been )?(?:full|exhausted|100% (?:used|full)|overflow)|[Rr]an out of (?:connections|workers|threads)|QueuePool limit", "Everything in the pool or queue is in use, so new work has to wait or is thrown away."),
    ("limit", r"rate[ -]?limit(?:ed|\w{0,10} (?:exceeded|reached|hit))|[Tt]oo [Mm]any [Rr]equests|\b429\b|quota exceeded", "The other side limits how many requests are allowed."),
    ("timeout", r"[Tt]imed[ -]?out|TIMED[ _]?OUT|ETIMEDOUT|(?:^|[\w.]{0,60}\b)Timeout(?:Error|Exception)?(?::|$)|(?:read|connect|connection|request|gateway|socket|wait|operation|I/O|i/o|query|response|session|lock|handshake|upstream) time-?out\b|[Tt]imeout (?:expired|exceeded|reached|elapsed|while|waiting|after|occurred|error)|deadline exceeded|no response (?:from|in)", "An answer did not come in time."),
    ("lock", r"deadlock detected|Deadlock found|Lock wait timeout exceeded|database is locked", "Two operations blocked each other in the database."),
    ("disk", r"[Nn]o space left on device|disk (?:is )?full|ENOSPC", "The disk is full."),
    ("disk", r"[Rr]ead-only file system|Input/output error|EROFS", "The disk can't be written: it is read-only or damaged."),
    ("memory", r"Java heap space|GC overhead limit|[Oo]ut[ -]?[Oo]f[ -]?[Mm]emory|[Cc]annot allocate memory|Allowed memory size of (?:\d+) bytes|heap out of memory|OOMKilled|std::bad_alloc", "The program used all the memory that it may use."),
    ("memory", r"[Mm]aximum (?:recursion depth|call stack size) exceeded|stack level too deep|stack overflow", "A function calls itself without an end."),
    ("tls", r"certificate (?:has |is )?expired|certificate verify failed: certificate has expired|CERT_HAS_EXPIRED", "The certificate of the other side has expired."),
    ("tls", r"certificate verify failed|self[- ]signed certificate|unable to (?:find valid certification path|get local issuer|verify the first)|x509: certificate|signed by unknown authority", "This machine does not trust the certificate of the other side."),
    ("login", rf"password authentication failed for user {_Q}({_W})|Access denied for user {_Q}({_W})", "The database refused the login of “{0}”."),
    ("login", r"[Aa]uthentication failed|[Ii]nvalid (?:credentials|password|token|api key|API key|signature)|401 Unauthorized|[Tt]oken (?:has |is )?expired|JWT expired|[Uu]nauthori[sz]ed", "The login, token or key was not accepted."),
    ("permission", rf"[Pp]ermission denied:? {_Q}([/\w.-]{{2,160}})?", "The program has no right to use {0}."),
    ("permission", r"EACCES|EPERM|[Oo]peration not permitted|[Aa]ccess (?:is )?denied|403 Forbidden", "The program has no right to do this."),
    ("refused", r"[Aa]ddress already in use|EADDRINUSE|Only one usage of each socket", "Another program already uses this port."),
    ("missing", rf"(?:No such file or directory|ENOENT[^'\n]{{0,60}}|cannot find the (?:file|path)[^'\n]{{0,40}}|Could not find file):? {_Q}([/\w.\\: -]{{2,160}}?){_Q}(?:$|\s|,|\.)", "The file {0} does not exist here."),
    ("missing", r"[Nn]o such file or directory|cannot find the (?:file|path) specified", "A file or folder does not exist here."),
    ("missing", rf"(?:relation|table) {_Q}({_W}){_Q} (?:does not|doesn't) exist|no such table: ({_W})|Table {_Q}({_W}){_Q} doesn't exist", "The table “{0}” does not exist. Was the last migration run?"),
    ("missing", rf"column {_Q}({_W}){_Q} (?:of relation \S+ )?does not exist|Unknown column {_Q}({_W})", "The column “{0}” does not exist. Was the last migration run?"),
    ("missing", rf"object has no attribute {_Q}({_W})", "The object has no “{0}”. Is the name spelled right, or is it another kind of object than expected?"),
    ("missing", rf"name {_Q}({_W}){_Q} is not defined|({_W}) is not defined", "The name “{0}” is not known here."),
    ("missing", rf"({_W}) is not a function", "“{0}” is not a function here."),
    ("missing", rf"[Uu]ndefined (?:array key|index:?|variable:?|offset:?) {_Q}({_W})", "“{0}” is not set here."),
    ("duplicate", rf"duplicate key value violates unique constraint {_Q}({_W})", "A row with the same key is there already (rule “{0}”)."),
    ("duplicate", r"Duplicate entry {0,1}'?([^'\n]{1,80})'? for key", "A row with the key “{0}” is there already."),
    ("constraint", rf"null value in column {_Q}({_W})", "The column “{0}” must have a value, and there is none."),
    ("constraint", r"violates (foreign key|check|not-null) constraint|FOREIGN KEY constraint failed|Cannot (?:add|delete) or update a (?:child|parent) row", "The database refused the row because of one of its rules."),
    ("parse", r"Unexpected token '?<'?|Expecting value: line 1 column 1|Unexpected end of JSON|invalid character '<'", "The answer is not JSON. Often it is empty, or an HTML error page."),
    ("parse", r"invalid literal for int\(\) with base \d+: '([^'\n]{0,80})'|For input string: \"([^\"\n]{0,80})\"|strconv\.\w+: parsing \"([^\"\n]{0,80})\"", "“{0}” is not a number."),
    ("parse", r"codec can't (?:decode|encode)|invalid (?:start|continuation) byte|Malformed UTF-8", "The text has another encoding than expected (not UTF-8)."),
    ("connection", r"[Cc]onnection reset|ECONNRESET|[Bb]roken pipe|EPIPE|socket hang up|server closed the connection|[Cc]onnection (?:was )?closed|unexpected EOF|[Rr]emote end closed", "The other side closed the connection while it was in use."),
    ("unavailable", r"50[234] (?:Bad Gateway|Service Unavailable|Gateway Time-?out)|status(?: code)?:? 50[0234]|[Ss]ervice [Uu]navailable|UNAVAILABLE", "Another service answered that it cannot work right now."),
    ("config", rf"(?:[Mm]issing (?:required )?(?:environment variable|env var|setting|config(?:uration)?(?: key)?|property)|[Ee]nvironment variable):? {_Q}({_W}){_Q}", "The setting “{0}” is missing."),
    ("config", rf"unknown (?:directive|option|keyword|key|flag) {_Q}({_W})|unrecognized (?:arguments?|option)s?:? {_Q}([\w.=-]{{1,80}})", "The setting “{0}” is not known. Is it spelled right for this version?"),
    ("check", r"[Aa]ssertion .{0,200}failed|^Assertion(?:Error)?\b|assertion failed", "The code checks here that something is true, and it was not."),
    ("crash", r"SIGSEGV|[Ss]egmentation fault|heap-use-after-free|double free|core dumped|SIGABRT|access violation", "The program used memory that it may not use, and the system stopped it."),
    # Less exact ones, after all others. They come from 790,000 messages that programs throw with an
    # exception whose name tells the kind: these are the phrases that belong to one kind only.
    ("install", r"\bnot installed\b|pip3? install |npm (?:install|i) |apt(?:-get)? install ", "A program or package that is needed is not installed here."),
    ("memory", r"(?:[Ff]ailed|[Uu]nable|[Cc]ould not|[Cc]annot) (?:to )?allocate|allocation failed", "The program could not get the memory that it asked for."),
    ("timeout", r"did not (?:respond|answer|complete|finish|start|stop|become \w{1,20}) (?:in|within)|within the (?:grace period|deadline|time limit)|took too long", "Something took longer than it is allowed to."),
    ("dns", r"(?:[Ff]ailed|[Uu]nable|[Cc]ould not|[Cc]annot|[Cc]an't|[Ee]rror) (?:to )?(?:resolv(?:e|ing)|look(?:ing)? up) .{0,30}\b(?:host|hostname|domain|address)\b", "The name of a server could not be turned into an address."),
    ("refused", r"(?:[Ff]ailed|[Uu]nable|[Cc]ould not|[Cc]annot|[Cc]an't) (?:to )?(?:re)?connect|[Cc]onnect(?:ion)? (?:attempt )?failed", "The program could not connect to another one."),
    ("connection", r"[Cc]onnection (?:was |is )?(?:lost|dropped|terminated|aborted)|[Ll]ost (?:the )?connection|\b[Dd]isconnected\b", "A connection broke while it was in use."),
    ("tls", r"\b(?:SSL|TLS|ssl|tls)\b.{0,30}(?:fail|error)|[Hh]andshake fail", "The encrypted connection could not be made."),
    ("permission", r"\b(?:not authori[sz]ed|no permission|insufficient (?:privileges?|permissions?|rights)|not (?:have|has) (?:the )?(?:permission|rights))|[Pp]ermission denied", "The user or program has no right to do this."),
    ("login", r"\b(?:[Ll]ogin|[Ss]ign-?in|[Aa]uthentication|JWT|jwt|[Tt]oken|[Cc]redentials?|[Pp]assword)\b.{0,30}\b(?:failed|rejected|invalid|expired|incorrect|wrong)\b", "The login, token or key was not accepted."),
    ("parse", r"[Ss]yntax error|\b[Mm]alformed\b|(?:[Ff]ailed|[Uu]nable|[Cc]ould not|[Cc]annot|[Cc]an't) (?:to )?(?:parse|decode|deserialize|unmarshal)", "The text or data has another form than expected."),
    ("limit", r"\b(?:limit|quota|maximum)\b.{0,30}\b(?:exceeded|reached)\b|\bexceed(?:s|ed)?\b.{0,40}\b(?:limit|quota|maximum)\b", "A limit was reached."),
    ("duplicate", r"\balready exists?\b", "Something with this name or key is there already."),
    ("missing", r"\b(?:not found|(?:does|do|did) not exist|doesn't exist|could not (?:find|be found)|cannot find|can't find|unable to find|no longer exists)\b", "Something that the program needs is not there."),
    ("file", r"(?:[Ff]ailed|[Uu]nable|[Cc]ould not|[Cc]annot|[Cc]an't|[Ee]rror) (?:to |while |when )?(?:open|read|writ|creat|delet|remov|renam|clos|copy|stat|flush|sav)\w{0,5} .{0,60}\b(?:file|files|directory|dir|folder|path|disk)\b", "The program could not read, write or delete a file or folder."),
    ("unavailable", r"\b[Uu]navailable\b", "Something that is needed does not work right now."),
    ("unsupported", r"\bnot (?:yet )?(?:supported|implemented)\b|\b[Uu]nsupported\b", "The program does not know how to do this."),
    ("stopped", r"\b[Ii]nterrupted\b|\b(?:context|operation|request|task|job) (?:was )?cancell?ed\b|terminated by signal", "The work was cancelled or interrupted before it was done."),
]  # fmt: skip
_BY_WORDS = [(kind, re.compile(rule), say) for kind, rule, say in _SAID]


@dataclass(frozen=True)
class Explanation:
    kind: str
    title: str
    what: str
    look: str
    sure: bool = True  # False: the model's guess


_KEY = re.compile(r"(?:key '|key :|^['\"]?)([\w .:/-]{1,80}?)['\"]?(?:$| not found| was not)")


def of_class(name: str) -> str:
    """The kind of an exception by its name, "" if the name says nothing."""
    bare = re.split(r"[.\\:]+", name.strip())[-1]
    if bare in ("Exception", "Error", "RuntimeException", "RuntimeError", "Throwable", "panic", "StandardError"):  # fmt: skip
        return ""
    return next((kind for kind, rule in _BY_CLASS if rule.search(bare)), "")


@lru_cache(maxsize=16_384)
def explain(error: str, message: str) -> Explanation | None:
    """``error``: the name of the exception, "" if there is none."""
    text = f"{error}: {message[:2_000]}" if error else message[:2_000]
    by_name = of_class(error) if error else ""
    if error.split(".")[-1] in ("KeyError", "KeyNotFoundException") and (m := _KEY.search(message)):
        k = KINDS["missing"]
        return Explanation("missing", k.title, f"The key “{m[1]}” is not there.", "Print which keys there are. Does this input lack it, or is it spelled in another way?")  # fmt: skip
    for kind, rule, say in _BY_WORDS:
        m = rule.search(text)
        if m is None:
            continue
        if by_name and by_name != kind and error.split(".")[-1] not in _GENERAL and kind in ("timeout", "connection", "unavailable", "limit"):  # fmt: skip
            continue  # the name is more exact than such a common word
        k, values = KINDS[kind], [g for g in m.groups() if g]
        if "{" in say and len(values) <= say.count("{") - 1:
            say = k.what
        return Explanation(kind, k.title, say.format(*values) if "{" in say else say, k.look)
    if by_name:
        k = KINDS[by_name]
        return Explanation(by_name, k.title, k.what, k.look)
    return None
