export namespace config {
	
	export class Config {
	    githubRepo: string;
	    githubToken: string;
	    checkUpdatesOnStartup: boolean;
	    notifications: boolean;
	    dnsIntervalSec: number;
	    pingIntervalMs: number;
	    otxApiKey: string;
	
	    static createFrom(source: any = {}) {
	        return new Config(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.githubRepo = source["githubRepo"];
	        this.githubToken = source["githubToken"];
	        this.checkUpdatesOnStartup = source["checkUpdatesOnStartup"];
	        this.notifications = source["notifications"];
	        this.dnsIntervalSec = source["dnsIntervalSec"];
	        this.pingIntervalMs = source["pingIntervalMs"];
	        this.otxApiKey = source["otxApiKey"];
	    }
	}

}

export namespace core {
	
	export class MonitorInfo {
	    id: string;
	    kind: string;
	    label: string;
	    status: string;
	    detail: string;
	    // Go type: time
	    startedAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new MonitorInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.kind = source["kind"];
	        this.label = source["label"];
	        this.status = source["status"];
	        this.detail = source["detail"];
	        this.startedAt = this.convertValues(source["startedAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace dnsinspect {
	
	export class Record {
	    type: string;
	    name: string;
	    ttl: number;
	    value: string;
	    priority: number;
	
	    static createFrom(source: any = {}) {
	        return new Record(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.name = source["name"];
	        this.ttl = source["ttl"];
	        this.value = source["value"];
	        this.priority = source["priority"];
	    }
	}
	export class TypeResult {
	    type: string;
	    name: string;
	    records: Record[];
	    rttMs: number;
	    error: string;
	    status: string;
	
	    static createFrom(source: any = {}) {
	        return new TypeResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.name = source["name"];
	        this.records = this.convertValues(source["records"], Record);
	        this.rttMs = source["rttMs"];
	        this.error = source["error"];
	        this.status = source["status"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Report {
	    // Go type: time
	    at: any;
	    domain: string;
	    resolverAddr: string;
	    results: TypeResult[];
	    ptr: Record<string, string>;
	    dnssec: boolean;
	    totalMs: number;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.domain = source["domain"];
	        this.resolverAddr = source["resolverAddr"];
	        this.results = this.convertValues(source["results"], TypeResult);
	        this.ptr = source["ptr"];
	        this.dnssec = source["dnssec"];
	        this.totalMs = source["totalMs"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace dnsprop {
	
	export class Resolver {
	    name: string;
	    addr: string;
	    country: string;
	
	    static createFrom(source: any = {}) {
	        return new Resolver(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.addr = source["addr"];
	        this.country = source["country"];
	    }
	}
	export class Result {
	    resolver: Resolver;
	    answers: string[];
	    ttl: number;
	    rttMs: number;
	    error: string;
	    state: string;
	
	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.resolver = this.convertValues(source["resolver"], Resolver);
	        this.answers = source["answers"];
	        this.ttl = source["ttl"];
	        this.rttMs = source["rttMs"];
	        this.error = source["error"];
	        this.state = source["state"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Run {
	    // Go type: time
	    at: any;
	    domain: string;
	    type: string;
	    expected: string;
	    results: Result[];
	    upToDate: number;
	    total: number;
	    converged: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Run(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.domain = source["domain"];
	        this.type = source["type"];
	        this.expected = source["expected"];
	        this.results = this.convertValues(source["results"], Result);
	        this.upToDate = source["upToDate"];
	        this.total = source["total"];
	        this.converged = source["converged"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace httpcheck {
	
	export class Hop {
	    url: string;
	    ip: string;
	    status: number;
	    statusText: string;
	    protocol: string;
	    tls: boolean;
	    location: string;
	    redirect: boolean;
	    rttMs: number;
	    headers: Record<string, string>;
	    server: string;
	    contentType: string;
	    contentLength: number;
	    title: string;
	
	    static createFrom(source: any = {}) {
	        return new Hop(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.url = source["url"];
	        this.ip = source["ip"];
	        this.status = source["status"];
	        this.statusText = source["statusText"];
	        this.protocol = source["protocol"];
	        this.tls = source["tls"];
	        this.location = source["location"];
	        this.redirect = source["redirect"];
	        this.rttMs = source["rttMs"];
	        this.headers = source["headers"];
	        this.server = source["server"];
	        this.contentType = source["contentType"];
	        this.contentLength = source["contentLength"];
	        this.title = source["title"];
	    }
	}
	export class Options {
	    method: string;
	    followRedirects: boolean;
	    maxRedirects: number;
	    browserUA: boolean;
	    insecureTLS: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Options(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.method = source["method"];
	        this.followRedirects = source["followRedirects"];
	        this.maxRedirects = source["maxRedirects"];
	        this.browserUA = source["browserUA"];
	        this.insecureTLS = source["insecureTLS"];
	    }
	}
	export class SecurityHeaders {
	    hsts: string;
	    csp: string;
	    xFrameOptions: string;
	    xContentTypeOptions: string;
	    referrerPolicy: string;
	    permissionsPolicy: string;
	    score: number;
	
	    static createFrom(source: any = {}) {
	        return new SecurityHeaders(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.hsts = source["hsts"];
	        this.csp = source["csp"];
	        this.xFrameOptions = source["xFrameOptions"];
	        this.xContentTypeOptions = source["xContentTypeOptions"];
	        this.referrerPolicy = source["referrerPolicy"];
	        this.permissionsPolicy = source["permissionsPolicy"];
	        this.score = source["score"];
	    }
	}
	export class Report {
	    // Go type: time
	    at: any;
	    url: string;
	    finalUrl: string;
	    hops: Hop[];
	    totalMs: number;
	    redirectLoop: boolean;
	    tooManyRedirects: boolean;
	    security: SecurityHeaders;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.url = source["url"];
	        this.finalUrl = source["finalUrl"];
	        this.hops = this.convertValues(source["hops"], Hop);
	        this.totalMs = source["totalMs"];
	        this.redirectLoop = source["redirectLoop"];
	        this.tooManyRedirects = source["tooManyRedirects"];
	        this.security = this.convertValues(source["security"], SecurityHeaders);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace osint {
	
	export class Edge {
	    from: string;
	    to: string;
	    kind: string;
	
	    static createFrom(source: any = {}) {
	        return new Edge(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.from = source["from"];
	        this.to = source["to"];
	        this.kind = source["kind"];
	    }
	}
	export class Source {
	    name: string;
	    status: string;
	    count: number;
	    ms: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new Source(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.status = source["status"];
	        this.count = source["count"];
	        this.ms = source["ms"];
	        this.error = source["error"];
	    }
	}
	export class Node {
	    id: string;
	    kind: string;
	    label: string;
	    flagged: boolean;
	    sources: string[];
	    data: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new Node(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.kind = source["kind"];
	        this.label = source["label"];
	        this.flagged = source["flagged"];
	        this.sources = source["sources"];
	        this.data = source["data"];
	    }
	}
	export class Graph {
	    runId: string;
	    // Go type: time
	    at: any;
	    target: string;
	    kind: string;
	    domain: string;
	    nodes: Node[];
	    edges: Edge[];
	    sources: Source[];
	    durationMs: number;
	    cancelled: boolean;
	    truncated: boolean;
	    limits: string[];
	
	    static createFrom(source: any = {}) {
	        return new Graph(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.runId = source["runId"];
	        this.at = this.convertValues(source["at"], null);
	        this.target = source["target"];
	        this.kind = source["kind"];
	        this.domain = source["domain"];
	        this.nodes = this.convertValues(source["nodes"], Node);
	        this.edges = this.convertValues(source["edges"], Edge);
	        this.sources = this.convertValues(source["sources"], Source);
	        this.durationMs = source["durationMs"];
	        this.cancelled = source["cancelled"];
	        this.truncated = source["truncated"];
	        this.limits = source["limits"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class Options {
	    sources: string[];
	    depth: number;
	    resolve: boolean;
	    maxHosts: number;
	
	    static createFrom(source: any = {}) {
	        return new Options(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sources = source["sources"];
	        this.depth = source["depth"];
	        this.resolve = source["resolve"];
	        this.maxHosts = source["maxHosts"];
	    }
	}

}

export namespace ping {
	
	export class Stats {
	    target: string;
	    ip: string;
	    proto: string;
	    sent: number;
	    recv: number;
	    lossPct: number;
	    lastMs: number;
	    minMs: number;
	    avgMs: number;
	    maxMs: number;
	    jitterMs: number;
	    consecutiveLost: number;
	
	    static createFrom(source: any = {}) {
	        return new Stats(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target = source["target"];
	        this.ip = source["ip"];
	        this.proto = source["proto"];
	        this.sent = source["sent"];
	        this.recv = source["recv"];
	        this.lossPct = source["lossPct"];
	        this.lastMs = source["lastMs"];
	        this.minMs = source["minMs"];
	        this.avgMs = source["avgMs"];
	        this.maxMs = source["maxMs"];
	        this.jitterMs = source["jitterMs"];
	        this.consecutiveLost = source["consecutiveLost"];
	    }
	}

}

export namespace ports {
	
	export class Info {
	    input: string;
	    cidr: string;
	    version: number;
	    prefix: number;
	    address: string;
	    network: string;
	    broadcast: string;
	    firstHost: string;
	    lastHost: string;
	    hosts: string;
	    netmask: string;
	    wildcard: string;
	    netmaskBinary: string;
	    class: string;
	    scope: string;
	
	    static createFrom(source: any = {}) {
	        return new Info(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.input = source["input"];
	        this.cidr = source["cidr"];
	        this.version = source["version"];
	        this.prefix = source["prefix"];
	        this.address = source["address"];
	        this.network = source["network"];
	        this.broadcast = source["broadcast"];
	        this.firstHost = source["firstHost"];
	        this.lastHost = source["lastHost"];
	        this.hosts = source["hosts"];
	        this.netmask = source["netmask"];
	        this.wildcard = source["wildcard"];
	        this.netmaskBinary = source["netmaskBinary"];
	        this.class = source["class"];
	        this.scope = source["scope"];
	    }
	}
	export class PortResult {
	    port: number;
	    state: string;
	    service: string;
	    rttMs: number;
	
	    static createFrom(source: any = {}) {
	        return new PortResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.port = source["port"];
	        this.state = source["state"];
	        this.service = source["service"];
	        this.rttMs = source["rttMs"];
	    }
	}
	export class ScanReport {
	    scanId: string;
	    // Go type: time
	    at: any;
	    host: string;
	    ip: string;
	    spec: string;
	    total: number;
	    done: number;
	    open: number;
	    closed: number;
	    filtered: number;
	    results: PortResult[];
	    durationMs: number;
	    cancelled: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ScanReport(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.scanId = source["scanId"];
	        this.at = this.convertValues(source["at"], null);
	        this.host = source["host"];
	        this.ip = source["ip"];
	        this.spec = source["spec"];
	        this.total = source["total"];
	        this.done = source["done"];
	        this.open = source["open"];
	        this.closed = source["closed"];
	        this.filtered = source["filtered"];
	        this.results = this.convertValues(source["results"], PortResult);
	        this.durationMs = source["durationMs"];
	        this.cancelled = source["cancelled"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace tlscert {
	
	export class Cert {
	    subject: string;
	    subjectOrg: string;
	    issuer: string;
	    issuerOrg: string;
	    serial: string;
	    // Go type: time
	    notBefore: any;
	    // Go type: time
	    notAfter: any;
	    daysLeft: number;
	    sans: string[];
	    sigAlg: string;
	    keyAlg: string;
	    keyBits: number;
	    sha256: string;
	    isCA: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Cert(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.subject = source["subject"];
	        this.subjectOrg = source["subjectOrg"];
	        this.issuer = source["issuer"];
	        this.issuerOrg = source["issuerOrg"];
	        this.serial = source["serial"];
	        this.notBefore = this.convertValues(source["notBefore"], null);
	        this.notAfter = this.convertValues(source["notAfter"], null);
	        this.daysLeft = source["daysLeft"];
	        this.sans = source["sans"];
	        this.sigAlg = source["sigAlg"];
	        this.keyAlg = source["keyAlg"];
	        this.keyBits = source["keyBits"];
	        this.sha256 = source["sha256"];
	        this.isCA = source["isCA"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Report {
	    // Go type: time
	    at: any;
	    host: string;
	    port: number;
	    serverName: string;
	    ip: string;
	    protocol: string;
	    cipher: string;
	    alpn: string;
	    ocspStapled: boolean;
	    chain: Cert[];
	    valid: boolean;
	    verifyError: string;
	    hostnameMatch: boolean;
	    selfSigned: boolean;
	    expired: boolean;
	    daysLeft: number;
	    handshakeMs: number;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.host = source["host"];
	        this.port = source["port"];
	        this.serverName = source["serverName"];
	        this.ip = source["ip"];
	        this.protocol = source["protocol"];
	        this.cipher = source["cipher"];
	        this.alpn = source["alpn"];
	        this.ocspStapled = source["ocspStapled"];
	        this.chain = this.convertValues(source["chain"], Cert);
	        this.valid = source["valid"];
	        this.verifyError = source["verifyError"];
	        this.hostnameMatch = source["hostnameMatch"];
	        this.selfSigned = source["selfSigned"];
	        this.expired = source["expired"];
	        this.daysLeft = source["daysLeft"];
	        this.handshakeMs = source["handshakeMs"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace update {
	
	export class Info {
	    current: string;
	    latest: string;
	    available: boolean;
	    url: string;
	    notes: string;
	    error: string;
	    // Go type: time
	    checkedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Info(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.current = source["current"];
	        this.latest = source["latest"];
	        this.available = source["available"];
	        this.url = source["url"];
	        this.notes = source["notes"];
	        this.error = source["error"];
	        this.checkedAt = this.convertValues(source["checkedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace whois {
	
	export class ASN {
	    number: number;
	    name: string;
	    country: string;
	    rir: string;
	    org: string;
	
	    static createFrom(source: any = {}) {
	        return new ASN(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.number = source["number"];
	        this.name = source["name"];
	        this.country = source["country"];
	        this.rir = source["rir"];
	        this.org = source["org"];
	    }
	}
	export class Domain {
	    name: string;
	    handle: string;
	    status: string[];
	    registrar: string;
	    registrarUrl: string;
	    created: string;
	    updated: string;
	    expires: string;
	    nameservers: string[];
	    dnssec: boolean;
	    registrant: string;
	
	    static createFrom(source: any = {}) {
	        return new Domain(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.handle = source["handle"];
	        this.status = source["status"];
	        this.registrar = source["registrar"];
	        this.registrarUrl = source["registrarUrl"];
	        this.created = source["created"];
	        this.updated = source["updated"];
	        this.expires = source["expires"];
	        this.nameservers = source["nameservers"];
	        this.dnssec = source["dnssec"];
	        this.registrant = source["registrant"];
	    }
	}
	export class IP {
	    start: string;
	    end: string;
	    cidr: string;
	    name: string;
	    handle: string;
	    country: string;
	    org: string;
	    rir: string;
	    abuse: string;
	    asn: number;
	    asnName: string;
	
	    static createFrom(source: any = {}) {
	        return new IP(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.start = source["start"];
	        this.end = source["end"];
	        this.cidr = source["cidr"];
	        this.name = source["name"];
	        this.handle = source["handle"];
	        this.country = source["country"];
	        this.org = source["org"];
	        this.rir = source["rir"];
	        this.abuse = source["abuse"];
	        this.asn = source["asn"];
	        this.asnName = source["asnName"];
	    }
	}
	export class Report {
	    // Go type: time
	    at: any;
	    query: string;
	    kind: string;
	    source: string;
	    server: string;
	    domain?: Domain;
	    ip?: IP;
	    asn?: ASN;
	    raw: string;
	    warning: string;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.query = source["query"];
	        this.kind = source["kind"];
	        this.source = source["source"];
	        this.server = source["server"];
	        this.domain = this.convertValues(source["domain"], Domain);
	        this.ip = this.convertValues(source["ip"], IP);
	        this.asn = this.convertValues(source["asn"], ASN);
	        this.raw = source["raw"];
	        this.warning = source["warning"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

