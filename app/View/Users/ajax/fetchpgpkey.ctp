<div class="popover_choice">
    <legend><?php echo __('Choose the key that you would like to use'); ?></legend>
    <p style="padding:0.3em 10px">
        <?php echo __("Do not blindly trust fetched keys and check the fingerprint from other source.") ?>
        <a href="https://evil32.com" rel="noreferrer noopener" target="_blank"><?php echo __("And do not check just Key ID, but whole fingerprint.") ?></a>
    </p>
    <div class="popover_choice_main" id="popover_choice_main">
        <table style="width:100%;">
            <tr>
                <th style="padding-left:10px; text-align:left;"><?php echo __('Key ID');?></th>
                <th style="text-align:left;"><?php echo __('Creation date');?></th>
                <th style="padding-right:10px; text-align:left;"><?php echo __('Associated E-mail addresses');?></th>
                <th style="padding-right:10px; text-align:left;"><?php echo __('Source');?></th>
            </tr>
        <?php foreach ($keys as $key):
            // doc: WKD is the domain operator's own publication for this
            // address (green); keys.openpgp.org only answers to a search
            // it has verified the address for (yellow); CIRCL's Hockeypuck
            // is a traditional keyserver with no verification at all, same
            // as keys.openpgp.org used to be before it added that (light
            // blue). Color is a hint, not the only signal - the Source
            // column states it in text too.
            $source = isset($key['source']) ? $key['source'] : '';
            $rowBackground = $source === 'wkd' ? '#d4edda'
                : ($source === 'keys.openpgp.org' ? '#fff3cd'
                : ($source === 'circl' ? '#d1ecf1' : 'transparent'));
        ?>
            <tr style="border-bottom:1px solid black;cursor:pointer;background-color:<?php echo h($rowBackground); ?>;" class="templateChoiceButton" data-fingerprint="<?php echo h($key['fingerprint']); ?>">
                <td role="button" tabindex="0" aria-label="<?php echo __('Select PGP key');?>" style="padding-left:10px; text-align:left;width:20%;" title="<?php echo h($key['fingerprint']); ?>"><?php echo h($key['key_id']); ?></td>
                <td style="text-align:left;width:15%;" title="<?php echo h($key['fingerprint']); ?>"><?php echo h($key['date']); ?></td>
                <td style="padding-right:10px; text-align:left;width:50%;" title="<?php echo h($key['fingerprint']); ?>">
                    <b><?php echo h(chunk_split($key['fingerprint'], 4, ' ')); ?></b><br>
                    <?= isset($key['address']) ? nl2br(h($key['address']), false) : ''; ?>
                </td>
                <td style="padding-right:10px; text-align:left;width:15%;"><?php echo h($source); ?></td>
            </tr>
        <?php endforeach; ?>
        </table>
    </div>
    <div role="button" tabindex="0" aria-label="<?php echo __('Cancel');?>" class="templateChoiceButton templateChoiceButtonLast" onclick="cancelPopoverForm();"><?php echo __('Cancel');?></div>
</div>
<script type="text/javascript">
    $(function() {
        resizePopoverBody();

        $('tr[data-fingerprint]').click(function () {
            var fingerprint = $(this).data('fingerprint');
            gpgSelect(fingerprint);
        });
    });

    $(window).resize(function() {
        resizePopoverBody();
    });
</script>
