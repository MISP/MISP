<?php
App::uses('MispAttribute', 'Model');
App::uses('ValueSignalLoader', 'Tools/ValueIntelligence');
App::uses('ValueEnrichmentTool', 'Tools/ValueIntelligence');

/**
 * Which widget draws which answer, and which widgets get a slot.
 *
 * The renderers say what they can draw; this says what is actually in
 * front of the reader. It takes the runs a value has in the store,
 * sorts their objects into shapes, asks each renderer whether it can
 * draw what it was handed, and returns the ones that said yes with
 * their computed data — then ranks them, because the Overview has room
 * for five and a value can easily have eight answers.
 *
 * ## Grouping is by template and nothing else
 *
 * An object goes to the renderer that claims its template. The loader
 * guarantees at most one claim per template, so the grouping cannot be
 * ambiguous and no precedence rule is needed. An object whose template
 * nobody claims goes nowhere and stays a chip, which is the honest
 * fallback rather than a defect.
 *
 * ## One widget per shape, and the newest answer takes it
 *
 * Where three modules all returned a geolocation, the strip shows one
 * map and the rest fold into chips. The alternative — one widget per
 * module — is three maps of the same address filling the row, which is
 * a per-module roster wearing a different hat. The
 * renderers merge the answers they are given and each says in its own
 * output which sources agreed; what *newest* decides is only the
 * headline, so a re-run visibly wins.
 *
 * ## The fallback order is an opinion, and it lives here
 *
 * A profile ranks shapes and most profiles rank nothing, so a stock
 * instance needs a sensible order rather than an arbitrary one. It is
 * per attribute type, because what matters first about an address is
 * not what matters first about a hash. It is **not** in the shipped
 * default profile: that document is neutral by construction and a
 * promotion order is a preference. In code it is a shipped default
 * that any profile overrides by saying something.
 */
class ValueRendererTool
{
    /** Widgets the Overview strip has room for. */
    const STRIP_MAX = 5;

    /**
     * Type prefix => shapes, best first. Matched on the whole type
     * first and then on the part before a `|`, so that `domain|ip` and
     * `ip-src|port` follow their base type without being listed twice.
     */
    const FALLBACK = array(
        'ip-src' => array('geolocation', 'network-ownership',
            'reputation', 'port-service-set', 'resolution-timeline',
            'certificate-set', 'vulnerability', 'prefix-reputation'),
        'ip-dst' => array('geolocation', 'network-ownership',
            'reputation', 'port-service-set', 'resolution-timeline',
            'certificate-set', 'vulnerability', 'prefix-reputation'),
        'domain' => array('resolution-timeline', 'registration',
            'reputation', 'certificate-set', 'geolocation',
            'port-service-set', 'page-capture'),
        'hostname' => array('resolution-timeline', 'registration',
            'reputation', 'certificate-set', 'geolocation',
            'port-service-set', 'page-capture'),
        'url' => array('page-capture', 'reputation',
            'resolution-timeline', 'certificate-set'),
        'link' => array('page-capture', 'reputation'),
        'uri' => array('page-capture', 'reputation'),
        'md5' => array('file-verdict', 'known-good'),
        'sha1' => array('file-verdict', 'known-good'),
        'sha256' => array('file-verdict', 'known-good'),
        'sha512' => array('file-verdict', 'known-good'),
        'ssdeep' => array('known-good', 'file-verdict'),
        'tlsh' => array('known-good', 'file-verdict'),
        'filename' => array('file-verdict', 'known-good'),
        'vulnerability' => array('vulnerability'),
        'cpe' => array('vulnerability'),
        'btc' => array('crypto-flow'),
        'xmr' => array('crypto-flow'),
        'dash' => array('crypto-flow'),
        'iban' => array('bank-account'),
        'bic' => array('bank-account'),
        'cc-number' => array('payment-card'),
        'phone-number' => array('phone'),
        'whois-registrant-email' => array('registration'),
        'email' => array('account-presence'),
        'email-src' => array('account-presence'),
        'email-dst' => array('account-presence'),
        'github-username' => array('account-presence'),
        'twitter-id' => array('account-presence'),
        'x509-fingerprint-sha1' => array('certificate-set'),
        'x509-fingerprint-sha256' => array('certificate-set'),
        'x509-fingerprint-md5' => array('certificate-set'),
        'ssh-fingerprint' => array('certificate-set'),
    );

    /**
     * What a value of a type nobody listed gets, so that a type this
     * list has never heard of still produces a sensible row rather
     * than an arbitrary one.
     */
    const FALLBACK_ANY = array(
        'reputation',
        'file-verdict',
        'known-good',
        'geolocation',
        'resolution-timeline',
        'network-ownership',
    );

    /**
     * Every renderer this instance has, keyed by shape id.
     *
     * @return array id => instance
     */
    public static function renderers()
    {
        return ValueSignalLoader::classes(
            ValueSignalLoader::SUBJECT_RENDERER
        );
    }

    /**
     * The same set as the editor's rail reads it: identity only.
     *
     * @return array id => config
     */
    public static function catalogue()
    {
        return ValueSignalLoader::catalogue(
            ValueSignalLoader::SUBJECT_RENDERER
        );
    }

    /**
     * Template name => the shape that draws it.
     *
     * @return array
     */
    public static function byTemplate()
    {
        $map = array();
        foreach (self::renderers() as $id => $renderer) {
            foreach ($renderer->templates as $template) {
                $map[$template] = $id;
            }
        }
        return $map;
    }

    /**
     * What a `/modules` entry says it returns: `objects` and
     * `objects_dynamic`, or null where it does not say.
     *
     * @param array $module One module, as `/modules` serves it
     * @return array|null
     */
    public static function declares(array $module)
    {
        $attributes = $module['mispattributes'] ?? null;
        if (!is_array($attributes) || !isset($attributes['objects'])
            || !is_array($attributes['objects'])
        ) {
            return null;
        }
        return array(
            'objects' => array_values($attributes['objects']),
            'objects_dynamic' => !empty($attributes['objects_dynamic']),
        );
    }

    /**
     * Module => `declares()`, from catalogue facts that carry it: a
     * list of rows with `name`, or a map keyed by name.
     *
     * @param array $facts
     * @return array
     */
    public static function declaredIn(array $facts)
    {
        $out = array();
        foreach ($facts as $key => $row) {
            if (!is_array($row) || empty($row['declares'])) {
                continue;
            }
            $out[(string)($row['name'] ?? $key)] = $row['declares'];
        }
        return $out;
    }

    /**
     * Shape id => the modules known to answer in it.
     *
     * A module that declares `objects` is placed by them; one that
     * declares none keeps the renderers' lists, and so does one whose
     * `objects_dynamic` says the list is open.
     *
     * @param array $declared module => its `mispattributes`, as
     *     `/modules` serves them
     * @return array
     */
    public static function answering(array $declared = array())
    {
        $byTemplate = self::byTemplate();
        $map = array();
        foreach (self::renderers() as $id => $renderer) {
            $map[$id] = array();
            foreach ((array)$renderer->modules as $module) {
                $module = (string)$module;
                $attributes = $declared[$module] ?? null;
                if (is_array($attributes)
                    && isset($attributes['objects'])
                    && is_array($attributes['objects'])
                    && empty($attributes['objects_dynamic'])
                ) {
                    continue;
                }
                $map[$id][$module] = true;
            }
        }
        foreach ($declared as $module => $attributes) {
            if (!is_array($attributes)
                || !isset($attributes['objects'])
                || !is_array($attributes['objects'])
            ) {
                continue;
            }
            foreach ($attributes['objects'] as $template) {
                if (is_string($template) && isset($byTemplate[$template])) {
                    $map[$byTemplate[$template]][(string)$module] = true;
                }
            }
        }
        foreach ($map as $id => $modules) {
            $map[$id] = array_keys($modules);
        }
        return $map;
    }

    /**
     * Whether a profile ranks a shape that a module it declares for one
     * of these types answers in, so that an empty slot would have
     * something to ask. Read from the declaration alone: whether those
     * modules are enabled here is the panel's question.
     *
     * @param array $plan From `ValueEnrichmentTool::planFor`
     * @param array $types `typesFor` output
     * @return bool
     */
    public static function ranksAskable(array $plan, array $types)
    {
        if (empty($plan['shapes'])) {
            return false;
        }
        $answering = self::answering();
        $known = array();
        foreach ($plan['shapes'] as $shape) {
            foreach ($answering[$shape] ?? array() as $module) {
                $known[$module] = true;
            }
        }
        $declared = ValueEnrichmentTool::declaredFor($plan, $types);
        foreach ($declared as $name => $declaredTypes) {
            if (!isset($known[$name])) {
                continue;
            }
            foreach ($declaredTypes as $type) {
                if (ValueEnrichmentTool::stateFor($plan, $name, $type)
                    !== ValueEnrichmentTool::STATE_NEVER
                ) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * What each empty slot can do about being empty.
     *
     * The profile decides which modules may be sent the value — its
     * selection: the ticked ones and the `auto` ones the page did not
     * fire — and the renderer decides which slot each would fill. A slot
     * asks the modules in both that have not been asked about this
     * value and are not being asked now.
     *
     * Adds to every slot `ask` (`module`, `type` pairs), `asked`
     * (modules answering in this shape that were asked and drew
     * nothing) and `unticked` (modules answer in this shape, the profile
     * selects none of them).
     *
     * @param array $slots `shape`, `widget` (null when empty)
     * @param array $selected The resolved selection, `name` and `type`
     * @param array $stored module => true, asked about this value
     * @param array $busy module => true, being asked now
     * @param bool $canRun
     * @param array|null $answering From `answering()`, read when null
     * @return array
     */
    public static function slotAsks(array $slots, array $selected,
        array $stored, array $busy, $canRun, $answering = null
    ) {
        if ($answering === null) {
            $answering = self::answering();
        }
        foreach ($slots as &$slot) {
            $slot['ask'] = array();
            $slot['asked'] = array();
            $slot['unticked'] = false;
            if ($slot['widget'] !== null) {
                continue;
            }
            $known = $answering[$slot['shape']] ?? array();
            foreach ($known as $module) {
                if (isset($stored[$module]) && !isset($busy[$module])) {
                    $slot['asked'][] = $module;
                }
            }
            $ticked = false;
            foreach ($selected as $entry) {
                if (!in_array($entry['name'], $known, true)) {
                    continue;
                }
                $ticked = true;
                if ($canRun && !isset($stored[$entry['name']])
                    && !isset($busy[$entry['name']])
                ) {
                    $slot['ask'][] = array(
                        'module' => $entry['name'],
                        'type' => $entry['type'],
                    );
                }
            }
            $slot['unticked'] = $canRun && !empty($known) && !$ticked;
        }
        unset($slot);
        return $slots;
    }

    /**
     * Every shape these runs can draw, with its data computed.
     *
     * Runs that failed, ran silent or hold nothing are skipped here
     * rather than filtered by the caller, because *a module answered
     * and had nothing to say* produces no widget for the same reason
     * it produces no ledger row: absence of an answer is not an
     * answer.
     *
     * @param array $runs Shaped runs, each with `module` and `objects`
     * @param array $facts What the page knows about the value, handed to
     *     every `prepare()`: `value`, `first_report`, `now` and
     *     `thresholds` (renderer id => that renderer's). Empty where the
     *     caller has none, and a renderer must draw without it.
     * @param array|null $only Shape ids to draw, for a caller reading a
     *     few of them; null draws every shape
     * @return array shape id => the drawing
     */
    public static function drawFor(array $runs, array $facts = array(),
        $only = null
    ) {
        $renderers = self::renderers();
        $byTemplate = self::byTemplate();
        if ($only !== null) {
            $byTemplate = array_intersect($byTemplate, $only);
        }
        $grouped = array();
        $loose = array();
        $cuts = array();
        foreach ($runs as $run) {
            if (!is_array($run)
                || ($run['state'] ?? null) !== 'ok'
            ) {
                continue;
            }
            $module = $run['module'] ?? null;
            $ranAt = self::ranAt($run);
            $cuts[$module] = array(
                'capped' => !empty($run['capped']),
                'total' => (int)($run['total'] ?? 0),
                'shown' => (int)($run['shown'] ?? 0),
                'kept' => (int)($run['kept'] ?? ($run['shown'] ?? 0)),
            );
            foreach (self::listOf($run, 'objects') as $object) {
                $name = $object['name'] ?? null;
                if ($name === null || !isset($byTemplate[$name])) {
                    continue;
                }
                $object['module'] = $module;
                $object['ran_at'] = $ranAt;
                $grouped[$byTemplate[$name]][] = $object;
            }
            /*
             * The run's own top-level attributes reach every shape its
             * objects reached. A renderer keyed on a template has no
             * business with them and every shipped one ignores them;
             * they are passed because the contract says they are, and
             * because a custom renderer for a module that answers in
             * bare attributes is a thing an instance may want.
             */
            $loose[$module] = self::listOf($run, 'attributes');
        }
        $drawn = array();
        foreach ($grouped as $id => $objects) {
            if (!isset($renderers[$id])) {
                continue;
            }
            $renderer = $renderers[$id];
            $attributes = self::attributesFor($objects, $loose);
            if (!$renderer->matches($objects, $attributes)) {
                continue;
            }
            $drawn[$id] = array(
                'shape' => $id,
                'description' => $renderer->description,
                'compact' => $renderer->compact,
                'full' => $renderer->full,
                'data' => $renderer->prepare($objects, $attributes,
                    $facts),
                'modules' => self::modulesOf($objects),
                'sources' => self::sourcesOf($objects, $cuts),
                'ran_at' => self::newestOf($objects),
                'objects' => count($objects),
            );
        }
        return $drawn;
    }

    /**
     * Whether the sources agree on each drawn shape's headline fact.
     *
     * @param array $drawn From `drawFor`, or a list of its entries
     * @return array shape id => the renderer's `agreement()`, for shapes
     *     that name a fact
     */
    public static function agreementFor(array $drawn)
    {
        $renderers = self::renderers();
        $out = array();
        foreach ($drawn as $shape) {
            $id = $shape['shape'] ?? null;
            if (!isset($renderers[$id])) {
                continue;
            }
            $one = $renderers[$id]->agreement((array)$shape['data']);
            if ($one !== null) {
                $out[$id] = $one;
            }
        }
        return $out;
    }

    /**
     * Every shape's sample answer, drawn the way drawFor() draws a real
     * one. A shape whose sample is missing, does not match or throws is
     * left out, so a custom renderer cannot break the page showing them.
     *
     * @return array shape id => compact, data, modules
     */
    public static function samples()
    {
        $out = array();
        foreach (self::renderers() as $id => $renderer) {
            try {
                $sample = $renderer->sample();
                $objects = $sample['objects'] ?? array();
                if (empty($objects)
                    || !$renderer->matches($objects, array())
                ) {
                    continue;
                }
                $out[$id] = array(
                    'compact' => $renderer->compact,
                    'data' => $renderer->prepare($objects, array(),
                        $sample['facts'] ?? array()),
                    'modules' => self::modulesOf($objects),
                );
            } catch (Throwable $e) {
                continue;
            }
        }
        return $out;
    }

    /**
     * The five shapes that get a slot, in the order they are drawn.
     *
     * **Three passes, and the order between them is the design.**
     *
     * 1. Shapes the profile ranked that this value answered, in the
     *    profile's order.
     * 2. Shapes the profile ranked that it did not, in the profile's
     *    order. These are the slots that read *not asked*.
     * 3. Shapes the shipped fallback names that this value answered,
     *    in the fallback's order.
     *
     * **A gap is information, but never more important than an
     * answer.** That is what puts pass 2 after pass 1 rather than
     * interleaved with it: a profile ranking six shapes where only the
     * sixth has an answer would otherwise fill the row with five empty
     * boxes and hide the one thing the value actually said. The eye
     * goes left first and the row is five wide; an answer earns the
     * left.
     *
     * **And the shipped fallback never draws a gap at all**, which is
     * the whole of how a default differs from a request. A ranking
     * says *these are the answers I want to see*, so its silence is
     * worth reporting; the fallback is only a sensible order, and a
     * stock instance that has never enriched anything would otherwise
     * draw five *not asked* boxes on every value — the permanently
     * empty first row this panel exists not to be.
     *
     * **Nothing else gets promoted.** A drawn shape that neither the
     * profile nor the fallback names stays a chip. The tempting extra
     * rule — *and then anything else, newest first, so nothing is
     * hidden* — reads as generosity and breaks the first rule the
     * whole discovery mechanism rests on: dropping a renderer into a
     * directory would then change what every reader on the instance
     * sees, with nobody having chosen it. A custom shape reaches the
     * strip the way every other preference does, by a profile saying
     * so.
     *
     * @param array $drawn From `drawFor`
     * @param array $ranked The profile's ordered shape ids
     * @param array $types The attribute types this value is
     * @return array Shape ids, at most `STRIP_MAX`
     */
    public static function promote(array $drawn, array $ranked,
        array $types
    ) {
        $catalogue = self::catalogue();
        $out = array();
        foreach ($ranked as $id) {
            if (isset($drawn[$id]) && !in_array($id, $out, true)) {
                $out[] = $id;
            }
        }
        foreach ($ranked as $id) {
            if (count($out) >= self::STRIP_MAX) {
                break;
            }
            /*
             * A ranked shape this instance has no renderer for is
             * skipped rather than drawn empty. *Not asked* would be
             * untrue of it — nothing here could draw it however many
             * modules answered — and the honest report of that belongs
             * in the editor, at declaration time, rather than as a
             * permanent box on every value page.
             */
            if (!isset($catalogue[$id]) || in_array($id, $out, true)) {
                continue;
            }
            $out[] = $id;
        }
        foreach (self::fallbackFor($types) as $id) {
            if (count($out) >= self::STRIP_MAX) {
                break;
            }
            if (isset($drawn[$id]) && !in_array($id, $out, true)) {
                $out[] = $id;
            }
        }
        return array_slice($out, 0, self::STRIP_MAX);
    }

    /**
     * The modules whose whole answer is already on the strip.
     *
     * A module drawn into a promoted widget has nothing left to say as
     * a chip: the widget is its answer drawn larger, and the cell
     * names it and dates it. So the panel drops its row rather than
     * restating three of its relations under a picture of them.
     *
     * **Whole, or not at all.** A module is covered only when every
     * object it returned reached a shape that got a slot. An object
     * whose template nobody claims, one drawn into a shape that missed
     * the five, a bare attribute and a `simplified` element are each
     * something the strip does not show — and the chip row is where
     * they show. A capped answer is not covered either: the widget
     * draws what was stored and the chip states what was found, and
     * *1,375 passive-dns* is the only place that number appears.
     *
     * **Except the value itself, which every module hands back.** A
     * `misp_standard` answer carries the attribute it was asked about
     * so the result can be merged into an event, and on a page about
     * that value it is the question rather than an answer —
     * `enrichmentKnown()` drops it for the same reason. Counting it as
     * something the strip does not show would leave a row under every
     * widget on the instance, which is this rule not applying at all.
     *
     * @param array $runs Shaped runs, as `drawFor` takes them
     * @param array $drawn From `drawFor`
     * @param array $promoted From `promote`
     * @param string|null $subject The value being enriched
     * @return array Module names
     */
    public static function covered(array $runs, array $drawn,
        array $promoted, $subject = null
    ) {
        $byTemplate = self::byTemplate();
        $out = array();
        foreach ($runs as $run) {
            if (!is_array($run) || ($run['state'] ?? null) !== 'ok') {
                continue;
            }
            $module = $run['module'] ?? null;
            $objects = self::listOf($run, 'objects');
            if ($module === null || empty($objects)
                || !empty($run['capped'])
                || self::loose($run, $subject)
            ) {
                continue;
            }
            $whole = true;
            foreach ($objects as $object) {
                $name = $object['name'] ?? null;
                $shape = $name === null || !isset($byTemplate[$name])
                    ? null
                    : $byTemplate[$name];
                if ($shape === null || !isset($drawn[$shape])
                    || !in_array($shape, $promoted, true)
                ) {
                    $whole = false;
                    break;
                }
            }
            if ($whole && !in_array($module, $out, true)) {
                $out[] = $module;
            }
        }
        return $out;
    }

    /**
     * Whether a run said anything outside its objects.
     *
     * The value it was asked about does not count, however it was
     * handed back — as a bare attribute by a `misp_standard` module,
     * as an element by a `simplified` one.
     *
     * @param array $run
     * @param string|null $subject
     * @return bool
     */
    private static function loose(array $run, $subject)
    {
        $lists = array(
            self::listOf($run, 'attributes'),
            self::listOf($run, 'elements'),
        );
        foreach ($lists as $list) {
            foreach ($list as $one) {
                $value = isset($one['value']) ? (string)$one['value'] : '';
                if ($value !== '' && $value !== (string)$subject) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * The shipped order for these types, deduplicated.
     *
     * A value is several types at once, so the orders are read in the
     * order the types were given and merged — the first type's
     * preferences lead, and the others contribute what they add.
     *
     * @param array $types Type names, or rows carrying `type`
     * @return array
     */
    public static function fallbackFor(array $types)
    {
        $out = array();
        foreach ($types as $row) {
            $type = is_array($row) && isset($row['type'])
                ? $row['type']
                : $row;
            foreach (self::fallbackForType((string)$type) as $id) {
                if (!in_array($id, $out, true)) {
                    $out[] = $id;
                }
            }
        }
        if (empty($out)) {
            return self::FALLBACK_ANY;
        }
        return $out;
    }

    /**
     * Which shapes a profile may rank on this instance, and why not
     * where it may not.
     *
     * Three states rather than two. A shape with a renderer and a
     * producer can be ranked and will draw. A shape with a renderer
     * and no producer can be ranked and will leave an empty slot until
     * somebody upstream moves, which is a thing the reader is owed at
     * declaration time rather than at read time. A shape a profile
     * names that this instance has no renderer for cannot draw at all
     * — a custom renderer was removed, or the document came from an
     * instance that had one.
     *
     * @param array $ranked What a profile ranks
     * @return array shape id => `ok`, `no_producer` or `unknown`
     */
    public static function standingOf(array $ranked)
    {
        $catalogue = self::catalogue();
        $out = array();
        foreach ($ranked as $id) {
            if (!isset($catalogue[$id])) {
                $out[$id] = 'unknown';
                continue;
            }
            $out[$id] = $catalogue[$id]['producer']
                === ValueRendererBase::PRODUCER_TODAY
                ? 'ok'
                : 'no_producer';
        }
        return $out;
    }

    /**
     * @param string $type
     * @return array
     */
    private static function fallbackForType($type)
    {
        if (isset(self::FALLBACK[$type])) {
            return self::FALLBACK[$type];
        }
        /*
         * A composite type follows its left half: `domain|ip` is a
         * question about a domain and `ip-src|port` about an address,
         * and listing every composite separately would be the same
         * opinion written four more times.
         */
        $pipe = strpos($type, '|');
        if ($pipe !== false) {
            $base = substr($type, 0, $pipe);
            if (isset(self::FALLBACK[$base])) {
                return self::FALLBACK[$base];
            }
        }
        return array();
    }

    /**
     * The loose attributes belonging to the modules that produced
     * these objects, flattened.
     *
     * @param array $objects
     * @param array $loose module => attributes
     * @return array
     */
    private static function attributesFor(array $objects, array $loose)
    {
        $out = array();
        foreach (self::modulesOf($objects) as $module) {
            foreach ($loose[$module] ?? array() as $attribute) {
                $out[] = $attribute;
            }
        }
        return $out;
    }

    /**
     * @param array $objects
     * @return array
     */
    private static function modulesOf(array $objects)
    {
        $out = array();
        foreach ($objects as $object) {
            $module = $object['module'] ?? null;
            if ($module !== null && !in_array($module, $out, true)) {
                $out[] = $module;
            }
        }
        return $out;
    }

    /**
     * What each module put into one drawing: its objects by template,
     * when it was asked, and how much of its answer is drawn.
     *
     * @param array $objects
     * @param array $cuts module => `capped`, `total`, `shown`, `kept` of
     *                    its run
     * @return array
     */
    private static function sourcesOf(array $objects, array $cuts)
    {
        $out = array();
        foreach ($objects as $object) {
            $module = $object['module'] ?? null;
            if ($module === null) {
                continue;
            }
            if (!isset($out[$module])) {
                $out[$module] = array(
                    'module' => $module,
                    'templates' => array(),
                    'ran_at' => null,
                ) + ($cuts[$module] ?? array(
                    'capped' => false,
                    'total' => 0,
                    'shown' => 0,
                    'kept' => 0,
                ));
            }
            $name = (string)($object['name'] ?? '');
            $out[$module]['templates'][$name]
                = ($out[$module]['templates'][$name] ?? 0) + 1;
            $ranAt = $object['ran_at'] ?? null;
            if ($ranAt !== null && ($out[$module]['ran_at'] === null
                || $ranAt > $out[$module]['ran_at'])
            ) {
                $out[$module]['ran_at'] = $ranAt;
            }
        }
        return array_values($out);
    }

    /**
     * @param array $objects
     * @return int|null
     */
    private static function newestOf(array $objects)
    {
        $newest = null;
        foreach ($objects as $object) {
            $ranAt = $object['ran_at'] ?? null;
            if ($ranAt !== null
                && ($newest === null || $ranAt > $newest)
            ) {
                $newest = $ranAt;
            }
        }
        return $newest;
    }

    /**
     * A `misp_standard` object — a module's answer or a stored event
     * object, which share the shape — as the renderers read it.
     *
     * @param array $object `Object` fields with an `Attribute` list
     * @return array
     */
    public static function shapeObject(array $object)
    {
        $attributes = array();
        foreach ($object['Attribute'] ?? array() as $attribute) {
            $attributes[] = array(
                'relation' => $attribute['object_relation'] ?? null,
                'type' => $attribute['type'] ?? null,
                'value' => $attribute['value'] ?? null,
                'category' => $attribute['category'] ?? null,
                'comment' => $attribute['comment'] ?? null,
                'to_ids' => !empty($attribute['to_ids']),
                'correlates' => self::correlates($attribute),
                'known' => false,
            );
        }
        return array(
            'name' => $object['name'] ?? null,
            'meta_category' => $object['meta-category'] ?? null,
            'description' => $object['description'] ?? null,
            'comment' => $object['comment'] ?? null,
            'attributes' => $attributes,
        );
    }

    /**
     * Whether a value is an identity, by MISP's own reckoning: the
     * attribute's `disable_correlation` flag (set from the object
     * template), then `NON_CORRELATING_TYPES` for an answer that omits
     * the flag.
     *
     * @param array $attribute
     * @return bool
     */
    public static function correlates(array $attribute)
    {
        if (!empty($attribute['disable_correlation'])) {
            return false;
        }
        if (empty($attribute['type'])) {
            return true;
        }
        return !in_array(
            $attribute['type'],
            MispAttribute::NON_CORRELATING_TYPES,
            true
        );
    }

    /**
     * When a run answered.
     *
     * A run off the wire has neither field and is answering now; one
     * out of the store carries how old it is rather than when it was,
     * because `age` is what the pane states and a stamp would have to
     * be re-derived on every read anyway.
     *
     * @param array $run
     * @return int
     */
    private static function ranAt(array $run)
    {
        if (isset($run['ran_at'])) {
            return (int)$run['ran_at'];
        }
        if (isset($run['age'])) {
            return time() - (int)$run['age'];
        }
        return time();
    }

    /**
     * @param array $run
     * @param string $key
     * @return array
     */
    private static function listOf(array $run, $key)
    {
        return isset($run[$key]) && is_array($run[$key])
            ? $run[$key]
            : array();
    }
}
