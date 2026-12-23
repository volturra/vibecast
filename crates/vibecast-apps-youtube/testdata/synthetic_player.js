// Synthetic stand-in for YouTube's player JavaScript (base.js), written for
// vibecast's tests. It has the shape the EJS solver looks for: one
// `(function (g) { var window = this; ... })(_yt_player)` wrapper whose body
// defines a stream-URL builder that calls `x.y("alr", "yes")`. The builder
// takes `(url, "s", signature)`, its object answers `set`/`get`, and its first
// prototype method other than `constructor`, `set`, `get` and `clone` applies
// both transforms.
//
// Signature transform: reverse the string, then swap the first and last
// characters back. n transform: reverse, then append `_` and the
// length.
var _yt_player = {};
(function (g) {
  var window = this;
  var unscramble = function (value) {
    var chars = value.split("").reverse();
    var first = chars[0];
    chars[0] = chars[chars.length - 1];
    chars[chars.length - 1] = first;
    return chars.join("");
  };
  var unthrottle = function (value) {
    return value.split("").reverse().join("") + "_" + value.length;
  };
  function StreamUrl(href, key, value) {
    this.href = href;
    this.params = {};
    if (key) {
      this.params[key] = value;
    }
  }
  StreamUrl.prototype.set = function (key, value) {
    this.params[key] = value;
  };
  StreamUrl.prototype.get = function (key) {
    return this.params[key];
  };
  StreamUrl.prototype.clone = function () {
    return new StreamUrl(this.href);
  };
  StreamUrl.prototype.decode = function () {
    if (this.params.s) {
      this.params.s = encodeURIComponent(unscramble(decodeURIComponent(this.params.s)));
    }
    if (this.params.n) {
      this.params.n = unthrottle(this.params.n);
    }
  };
  StreamUrl.prototype.mark = function () {};
  g.streamUrl = function (href, key, value) {
    var url = new StreamUrl(href, key, value);
    url.mark("alr", "yes");
    return url;
  };
  g.player = { signatureTimestamp: 20802001 };
})(_yt_player);
